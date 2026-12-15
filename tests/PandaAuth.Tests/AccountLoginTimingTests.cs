using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

/// <summary>
/// 登录时间侧信道回归：用户不存在时也必须付出一次密码哈希校验代价。
/// 只用「校验是否被调用」断言，不用计时断言——计时在 CI 上不稳定。
/// </summary>
public class AccountLoginTimingTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ThrottledLogin_Returns429WithRetryAdvice_AndSkipsPasswordWork(bool ipLimit)
    {
        var hasher = new RecordingPasswordHasher();
        using var provider = TestUserStoreHost.Create(new PandaAuth.Server.Configuration.AuthOptions
        {
            RateLimit = new() { IpPerMinute = ipLimit ? 1 : 10, AccountPerMinute = ipLimit ? 10 : 1 }
        }, hasher);
        await TestUserStoreHost.CreateAccountController(provider, hasher).Login(UnknownUser(), CancellationToken.None);
        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var result = Assert.IsType<ViewResult>(await controller.Login(UnknownUser(ipLimit ? "another-ghost" : "ghost-user"), CancellationToken.None));
        Assert.Equal(429, result.StatusCode);
        Assert.Equal("60", controller.Response.Headers["Retry-After"]);
        Assert.Equal(1, hasher.VerifyCalls);
    }

    [Theory]
    [InlineData(AccountAudience.Public, false, true, false, "legacy")]
    [InlineData(AccountAudience.Public, true, false, true, "email")]
    [InlineData(AccountAudience.Platform, true, false, false, "legacy")]
    [InlineData(AccountAudience.Platform, false, true, true, "email")]
    [InlineData(AccountAudience.Public, true, false, false, null)]
    public async Task Login_UsesOnlyTheConfiguredIdentifierForItsAudience(
        AccountAudience audience, bool publicEmail, bool platformEmail, bool confirmedEmail, string? subject)
    {
        var hasher = new RecordingPasswordHasher();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:EmailLogin:PublicEnabled"] = publicEmail.ToString(),
            ["Auth:EmailLogin:PlatformEnabled"] = platformEmail.ToString(),
        }).Build();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher, configuration: configuration);
        var users = provider.GetRequiredService<UserService>();
        var credentials = UnknownUser(" shared@example.com ");
        Assert.True((await users.CreateAsync(new PandaUser
        {
            Id = "legacy", Audience = audience, UserName = "shared@example.com",
            Email = "legacy@example.com", EmailConfirmed = true,
        }, credentials.Password)).Succeeded);
        Assert.True((await users.CreateAsync(new PandaUser
        {
            Id = "email", Audience = audience, UserName = "different-username",
            Email = "SHARED@example.com", EmailConfirmed = confirmedEmail,
        }, credentials.Password)).Succeeded);

        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var emailMode = audience == AccountAudience.Public ? publicEmail : platformEmail;
        controller.Request.Path = audience == AccountAudience.Public
            ? (emailMode ? "/account/public/login/email" : "/account/public/login")
            : (emailMode ? "/account/login/email" : "/account/login");
        credentials.ReturnUrl = "/connect/authorize?client_id=untrusted";
        var result = audience == AccountAudience.Public
            ? await controller.PublicLogin(credentials, CancellationToken.None)
            : await controller.Login(credentials, CancellationToken.None);

        var audit = await provider.GetRequiredService<PandaAuthDbContext>().LoginLogs.SingleAsync();
        Assert.Equal(subject, audit.UserId);
        Assert.Null(audit.ClientId);
        Assert.Equal(subject is not null, audit.Succeeded);
        Assert.Equal(1, hasher.VerifyCalls);
        if (subject is null)
            Assert.IsType<ViewResult>(result);
        else
            Assert.IsType<LocalRedirectResult>(result);
    }

    [Theory]
    [InlineData(true, "/account/login")]
    [InlineData(false, "/account/login/email")]
    public async Task FormFromAnotherLoginMode_IsRejectedWithoutUsingEitherIdentifier(bool enabled, string path)
    {
        var hasher = new RecordingPasswordHasher();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:EmailLogin:PlatformEnabled"] = enabled.ToString(),
        }).Build();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher, configuration: configuration);
        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        controller.Request.Path = path;

        Assert.IsType<BadRequestResult>(await controller.Login(UnknownUser(), CancellationToken.None));
        Assert.Equal(0, hasher.VerifyCalls);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().LoginLogs);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("https://t0000-auth.pandacloud.cc/")]
    [InlineData("https://auth.pandacloud.cc.invalid/")]
    [InlineData("https://auth.pandamade.net/")]
    public void CloudAndPandaMadeEmailLoginAreRestrictedToTheInternetIssuer(string? issuer)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config["Auth:Issuer"] = issuer;
        config["Auth:EmailLogin:CloudConsoleWebEnabled"] = "true";
        config["Auth:EmailLogin:PandaMadeAdminEnabled"] = "true";
        Assert.False(AccountEmailLogin.Required(config, FirstPartyClients.CloudConsoleWeb));
        Assert.False(AccountEmailLogin.Required(config, FirstPartyClients.PandamadeAdmin));
    }

    [Theory]
    [InlineData("panda-account-web", "AccountWebEnabled", AccountAudience.Public)]
    [InlineData("oasis-shared-web", "OasisSharedWebEnabled", AccountAudience.Public)]
    [InlineData("panda-drive-desktop", "DriveDesktopEnabled", AccountAudience.Public)]
    [InlineData("bamboo-web", "BambooWebEnabled", AccountAudience.Public)]
    [InlineData("cloud-console-web", "CloudConsoleWebEnabled", AccountAudience.Platform)]
    [InlineData("pandamade-admin", "PandaMadeAdminEnabled", AccountAudience.Platform)]
    [InlineData("panda-account-admin-web", "AccountAdminEnabled", AccountAudience.Platform)]
    public async Task AccountEmailChallenge_BindsClientAndReturnUrlAndNeverFallsBack(
        string clientId, string setting, AccountAudience audience)
    {
        var hasher = new RecordingPasswordHasher();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Auth:EmailLogin:" + setting] = "true",
        }).Build();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher, configuration: configuration);
        var users = provider.GetRequiredService<UserService>();
        var credentials = UnknownUser("owner@example.test");
        var user = new PandaUser { UserName = "legacy", Audience = audience, Email = credentials.UserName, EmailConfirmed = true };
        Assert.True((await users.CreateAsync(user, credentials.Password)).Succeeded);
        Assert.False(AccountEmailLogin.UsesEmail(configuration, audience));
        foreach (var client in new[] { "panda-account-web", "panda-account-admin-web", "bamboo-web", "bamboo-web-other",
                     "panda-drive-desktop", "panda-drive-desktop-other", "oasis-shared-web",
                     "oasis-web", "oasis-shared-web-other", "cloud-console-web", "cloud-console-web-other", "pandamade-admin", "pandamade-web", "pandamade-admin-other", "fleet-admin-web" })
            Assert.Equal(client == clientId, AccountEmailLogin.Required(configuration, client));
        Assert.True(AccountEmailLogin.ProtectsEmail(configuration, user));
        Assert.False(AccountEmailLogin.Satisfied(configuration, clientId, null, user));
        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var target = "/connect/authorize?client_id=" + clientId;
        var token = EmailLoginContinuation.Issue(controller.HttpContext, target, audience, clientId);
        Assert.IsType<BadRequestResult>(await controller.Login(continuation: token + "bad"));
        var view = Assert.IsType<ViewResult>(await controller.Login(continuation: token));
        Assert.Equal(true, view.ViewData["EmailLogin"]);
        Assert.Equal(audience == AccountAudience.Public, view.ViewData["PublicLogin"]);
        LoginViewModel Form(string name) => new()
        {
            Continuation = token, ReturnUrl = "/connect/authorize?client_id=untrusted", UserName = name, Password = credentials.Password,
        };
        controller.Request.Path = "/account/login";
        Assert.IsType<BadRequestResult>(await controller.Login(Form("legacy"), CancellationToken.None));
        controller.Request.Path = "/account/login/email";
        Assert.IsType<ViewResult>(await controller.Login(Form("legacy"), CancellationToken.None));
        controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        controller.Request.Path = "/account/login/email";
        var result = await controller.Login(Form(credentials.UserName), CancellationToken.None);
        Assert.Equal(target, Assert.IsType<LocalRedirectResult>(result).Url);
        configuration["Auth:EmailLogin:" + setting] = "false";
        Assert.IsType<BadRequestResult>(await controller.Login(Form(credentials.UserName), CancellationToken.None));

        var entries = await provider.GetRequiredService<PandaAuthDbContext>().LoginLogs.ToListAsync();
        Assert.Equal(2, entries.Count);
        Assert.Single(entries, entry => entry.Succeeded);
        Assert.All(entries, entry => Assert.Equal(clientId, entry.ClientId));
    }

    private static LoginViewModel UnknownUser(string userName = "ghost-user") => new()
    {
        UserName = userName,
        Password = "Sup3r$ecret-Password",
    };

    [Fact]
    public async Task UnknownUser_StillVerifiesPasswordOnceAgainstDummyHash()
    {
        var hasher = new RecordingPasswordHasher();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher);
        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var model = UnknownUser();

        var result = await controller.Login(model, CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.Equal(1, hasher.VerifyCalls);

        // 被校验的必须是那份固定 dummy 哈希（真实 Argon2 PHC 串），而不是空串或占位常量：
        // 否则校验会立即返回，侧信道依旧存在。
        Assert.NotNull(hasher.LastHashedPassword);
        Assert.StartsWith("$argon2id$", hasher.LastHashedPassword);
        Assert.Equal(model.Password, hasher.LastProvidedPassword);
        // 只断 PHC 前缀无法区分 dummy 哈希与任何别的真实哈希（两者前缀相同），
        // 故直接与单例持有的那份 dummy 哈希比对。
        Assert.Equal(provider.GetRequiredService<DummyPasswordHash>().Value, hasher.LastHashedPassword);
    }

    [Fact]
    public async Task UnknownUser_IsAuditedAsUserNotFound()
    {
        var hasher = new RecordingPasswordHasher();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher);
        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var model = UnknownUser();

        await controller.Login(model, CancellationToken.None);

        var dbContext = provider.GetRequiredService<PandaAuthDbContext>();
        var entry = await dbContext.LoginLogs.SingleAsync();
        Assert.Equal(model.UserName, entry.UserName);
        Assert.False(entry.Succeeded);
        Assert.Equal("user_not_found", entry.FailureReason);
    }

    [Fact]
    public async Task FrozenAccount_StillVerifiesPasswordOnceAgainstDummyHash()
    {
        // 冻结分支与「用户不存在」分支保持同一代价：文案已明示冻结，但耗时不应再额外区分路径。
        var hasher = new RecordingPasswordHasher();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher);
        var userManager = provider.GetRequiredService<UserService>();
        var frozen = new PandaUser { Audience = AccountAudience.Platform, UserName = "frozen-user", Status = UserStatus.Frozen };
        Assert.True((await userManager.CreateAsync(frozen, "Sup3r$ecret-Password")).Succeeded);

        var controller = TestUserStoreHost.CreateAccountController(provider, hasher);
        var model = UnknownUser("frozen-user");

        var result = await controller.Login(model, CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.Equal(1, hasher.VerifyCalls);
        // 与未知用户路径一致：校验的是固定 dummy 哈希，而不是该账号的真实哈希。
        // 注意断言强度：两者都是 $argon2id$ PHC 串，只断前缀无法区分——把控制器里的
        // dummyPasswordHash.Value 换成 user.PasswordHash，前缀断言照样通过。
        // 故显式断言「不是该账号的真实哈希」且「就是单例持有的那份 dummy 哈希」。
        Assert.NotNull(hasher.LastHashedPassword);
        Assert.StartsWith("$argon2id$", hasher.LastHashedPassword);
        Assert.NotEqual(frozen.PasswordHash, hasher.LastHashedPassword);
        Assert.Equal(provider.GetRequiredService<DummyPasswordHash>().Value, hasher.LastHashedPassword);
    }

    [Fact]
    public async Task DummyHash_IsComputedOnlyOnce_AcrossAttempts()
    {
        // dummy 哈希若每次现算，未知用户名会变成「一次哈希 + 一次校验」，比真实用户更慢。
        var hasher = new RecordingPasswordHasher();
        using var provider = TestUserStoreHost.Create(passwordHasher: hasher);

        // 每次登录新建控制器（等价于 MVC 的每请求一实例）。
        await TestUserStoreHost.CreateAccountController(provider, hasher)
            .Login(UnknownUser(), CancellationToken.None);
        await TestUserStoreHost.CreateAccountController(provider, hasher)
            .Login(UnknownUser("another-ghost"), CancellationToken.None);

        Assert.Equal(2, hasher.VerifyCalls);
        Assert.Equal(1, hasher.HashCalls);
    }

    /// <summary>记录调用次数的 hasher 替身；哈希转发给真实 Argon2 实现，保证被校验的是一份真实哈希。</summary>
    private sealed class RecordingPasswordHasher : IPasswordHasher
    {
        private readonly Argon2idPasswordHasher _inner = new();

        public int HashCalls { get; private set; }

        public int VerifyCalls { get; private set; }

        public string? LastHashedPassword { get; private set; }

        public string? LastProvidedPassword { get; private set; }

        public string Hash(string password)
        {
            HashCalls++;
            return _inner.Hash(password);
        }

        public PasswordVerificationOutcome Verify(
            string? hashedPassword, string providedPassword)
        {
            VerifyCalls++;
            LastHashedPassword = hashedPassword;
            LastProvidedPassword = providedPassword;
            return _inner.Verify(hashedPassword, providedPassword);
        }
    }
}
