using PandaAuth.Server.Infrastructure.Security.Mfa;
using System.Security.Claims;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

/// <summary>
/// CredentialController 安全路径测试：防枚举中性、发送门控（仅 Active 账号）、
/// 重置成功后令牌吊销、安全戳刷新与重置通知邮件、错误令牌拒绝后表单字段保留。
/// </summary>
public class CredentialControllerTests
{
    private sealed class StubEmailSender : IEmailSender
    {
        private static readonly Regex TokenPattern = new("[A-Za-z0-9_-]{43}", RegexOptions.Compiled);
        public ConcurrentQueue<(string Email, string Subject, string Body)> Messages { get; } = new();
        public ConcurrentQueue<string> ResetNotices { get; } = new();

        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct)
        {
            ResetNotices.Enqueue(email);
            return Task.CompletedTask;
        }

        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct)
        {
            Messages.Enqueue((email, subject, htmlBody));
            return Task.CompletedTask;
        }

        public string TakeToken()
        {
            Assert.True(Messages.TryDequeue(out var message));
            return Assert.Single(TokenPattern.Matches(message.Body).Select(match => match.Value));
        }
    }

    private static async Task<(CredentialController Controller, ServiceProvider Provider, StubEmailSender Sender, StubTokenRevoker Revoker, UserService Users)> CreateAsync()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMvcCore();
        services.AddAntiforgery();
        services.AddDbContext<PandaAuthDbContext>(builder => builder.UseInMemoryDatabase(Guid.NewGuid().ToString("N")));
        services.AddUserStore();
        services.AddMemoryCache();
        services.AddAuthentication();
        services.AddSingleton<LoginRateLimiter>();
        services.AddSingleton<DummyPasswordHash>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<IEmailSender, StubEmailSender>();
        var revoker = new StubTokenRevoker();
        services.AddSingleton<ITokenRevoker>(revoker);
        var pwned = new StubPwnedChecker();
        services.AddSingleton(pwned);
        services.AddSingleton<IPwnedPasswordChecker>(pwned);
        services.AddSingleton(new TotpSecretProtector(TestGrants.TotpKey, "v1"));
        services.AddScoped<TotpFactorService>();
        services.AddScoped<MfaService>();
        services.AddScoped<AccountVerificationService>();
        services.AddScoped<SecurityEventWriter>();
        services.AddScoped<SessionSecurityService>();
        var provider = services.BuildServiceProvider();

        var users = provider.GetRequiredService<UserService>();
        var controller = new CredentialController(
            users,
            provider.GetRequiredService<LoginSessionService>(),
            provider.GetRequiredService<LoginRateLimiter>(),
            provider.GetRequiredService<MfaService>(),
            provider.GetRequiredService<AccountVerificationService>(),
            provider.GetRequiredService<IEmailSender>(),
            provider.GetRequiredService<ITokenRevoker>(),
            provider.GetRequiredService<SecurityEventWriter>(),
            provider.GetRequiredService<SessionSecurityService>(),
            pwned,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger<CredentialController>())
        {
            ControllerContext = new ControllerContext(new ActionContext(
                new DefaultHttpContext { RequestServices = provider },
                new RouteData(),
                new ControllerActionDescriptor())),
            TempData = new TempDataDictionary(new DefaultHttpContext(), new NullTempDataProvider()),
        };
        return (controller, provider, (StubEmailSender)provider.GetRequiredService<IEmailSender>(), revoker, users);
    }

    private static async Task<PandaUser> SeedUserAsync(
        UserService users,
        string email,
        UserStatus status = UserStatus.Active,
        bool emailConfirmed = true)
    {
        var user = new PandaUser
        {
            Audience = AccountAudience.Platform, UserName = email,
            Email = email,
            Status = status,
            EmailConfirmed = emailConfirmed,
        };
        await users.CreateAsync(user, "Passw0rd!1234");
        return user;
    }

    [Fact]
    public async Task ForgotPassword_UnknownEmail_NeutralResponse_NoSend()
    {
        var (controller, _, sender, _, _) = await CreateAsync();

        var result = await controller.ForgotPassword(
            new ForgotPasswordViewModel { Email = "nobody@example.com" }, CancellationToken.None);

        // 中性跳转到重置页（无错误），且没有真实发送。
        var redirect = Assert.IsType<LocalRedirectResult>(result);
        Assert.Equal("/account/reset-password", redirect.Url);
        Assert.Equal("nobody@example.com", controller.TempData["ResetEmail"]);
        Assert.Empty(sender.Messages);
    }

    [Fact]
    public async Task ForgotPassword_FrozenAccount_IssuesButDoesNotSend()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        await SeedUserAsync(users, "frozen@example.com", UserStatus.Frozen);

        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "frozen@example.com" }, CancellationToken.None);

        // 签发照常（防枚举路径一致），发送被门控。
        Assert.Empty(sender.Messages);
    }

    [Fact]
    public async Task ForgotPassword_ActiveConfirmedAccount_SendsOneTimeToken()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        await SeedUserAsync(users, "ok@example.com");

        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "ok@example.com" }, CancellationToken.None);

        var message = Assert.Single(sender.Messages);
        Assert.Equal("ok@example.com", message.Email);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", sender.TakeToken());
    }

    [Fact]
    public async Task ResetPassword_ReturnsToEmailLoginWithoutDiscardingContinuation()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        const string email = "continue@example.com";
        const string target = "/login?continuation=email.test_1";
        controller.Request.Scheme = "https";
        controller.Request.Host = new("account.pandacloud.cc");
        await SeedUserAsync(users, email);
        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = email, ReturnUrl = target }, default);
        var form = Assert.IsType<ResetPasswordViewModel>(Assert.IsType<ViewResult>(controller.ResetPassword()).Model);
        Assert.Equal(target, form.ReturnUrl);
        var result = await controller.ResetPassword(new ResetPasswordViewModel
        {
            Email = form.Email, ReturnUrl = form.ReturnUrl, Token = sender.TakeToken(), NewPassword = "NewPass!2026x"
        }, default);
        Assert.Equal(target, Assert.IsType<LocalRedirectResult>(result).Url);
    }

    [Fact]
    public async Task ResetPassword_CorrectCode_SwapsPassword_RevokesTokens_RefreshesStamp()
    {
        var (controller, provider, sender, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "reset@example.com");
        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "reset@example.com" }, CancellationToken.None);
        var token = sender.TakeToken();
        var stampBefore = user.SecurityStamp;

        var result = await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "reset@example.com", Token = token, NewPassword = "NewPass!2026x" },
            CancellationToken.None);

        // 跳回登录页并携带发起方 returnUrl（成功形态），凭据与令牌全部更新。
        var redirect = Assert.IsType<RedirectToActionResult>(result);
        Assert.Equal("Account", redirect.ControllerName);
        Assert.Equal("Login", redirect.ActionName);
        Assert.Equal("/", redirect.RouteValues?["returnUrl"]); // 无发起方上下文时使用安全本地根路径
        var reloaded = await users.FindByIdAsync(user.Id);
        Assert.False(await users.CheckPasswordAsync(reloaded!, "Passw0rd!1234"));
        Assert.True(await users.CheckPasswordAsync(reloaded!, "NewPass!2026x"));
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.NotEqual(stampBefore, reloaded!.SecurityStamp);
        var securityEvent = Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().SecurityEvents);
        Assert.Equal("user.password_reset", securityEvent.EventType);
        Assert.Equal(user.Id, securityEvent.UserId);

        // 重置成功必须向账号持有人发出安全通知（受害者知情权）；恰好一封、发给原邮箱。
        Assert.Equal(["reset@example.com"], sender.ResetNotices);
    }

    [Fact]
    public async Task ResetPassword_WrongToken_RendersWithEnteredFields()
    {
        var (controller, _, _, _, users) = await CreateAsync();
        await SeedUserAsync(users, "keep@example.com");

        var result = await controller.ResetPassword(
            new ResetPasswordViewModel
            {
                Email = "keep@example.com",
                Token = "wrong-token-value-000000000000000",
                NewPassword = "NewPass!2026x",
                ReturnUrl = "/connect/authorize?client_id=admin-web",
            },
            CancellationToken.None);

        // 失败后带 model 重渲染：邮箱/令牌/ReturnUrl 保留，用户改掉错误项即可重试，不必重抄。
        var view = Assert.IsType<ViewResult>(result);
        var model = Assert.IsType<ResetPasswordViewModel>(view.Model);
        Assert.Equal("keep@example.com", model.Email);
        Assert.Equal("wrong-token-value-000000000000000", model.Token);
        Assert.True(view.ViewData.ModelState[string.Empty]!.Errors.Count > 0);
    }

    [Fact]
    public async Task ResetPassword_ReturnUrlFromForgotFlowIsPreserved()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        await SeedUserAsync(users, "ctx@example.com");

        // 忘记密码携带发起方上下文（OIDC authorize URL）
        await controller.ForgotPassword(
            new ForgotPasswordViewModel { Email = "ctx@example.com", ReturnUrl = "/connect/authorize?client_id=admin-web" },
            CancellationToken.None);
        Assert.Equal("/connect/authorize?client_id=admin-web", controller.TempData["ReturnUrl"]);

        // GET 重置页把上下文放进表单模型
        var resetView = Assert.IsType<ViewResult>(controller.ResetPassword());
        var vm = Assert.IsType<ResetPasswordViewModel>(resetView.Model);
        Assert.Equal("/connect/authorize?client_id=admin-web", vm.ReturnUrl);

        // 重置成功 → 登录页带着 returnUrl（登录后回到原发起方而非门户首页）
        var token = sender.TakeToken();
        var result = await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "ctx@example.com", Token = token, NewPassword = "NewPass!2026x", ReturnUrl = "/connect/authorize?client_id=admin-web" },
            CancellationToken.None);
        var redirect = Assert.IsType<RedirectToActionResult>(result);
        Assert.Equal("/connect/authorize?client_id=admin-web", redirect.RouteValues?["returnUrl"]);
    }

    [Fact]
    public async Task ChangePassword_LocalReturnUrl_IsPreservedForCancelNavigation()
    {
        var (controller, _, _, _, _) = await CreateAsync();

        var result = controller.ChangePassword(controller.HttpContext.RequestServices.GetRequiredService<IAntiforgery>(), "/admin");

        var view = Assert.IsType<ViewResult>(result);
        var model = Assert.IsType<ChangePasswordViewModel>(view.Model);
        Assert.Equal("/admin", model.ReturnUrl);
    }

    [Fact]
    public async Task ChangePassword_ExternalReturnUrl_UsesRootForCancelNavigation()
    {
        var (controller, _, _, _, _) = await CreateAsync();

        var result = controller.ChangePassword(controller.HttpContext.RequestServices.GetRequiredService<IAntiforgery>(), "https://attacker.example/admin");

        var view = Assert.IsType<ViewResult>(result);
        var model = Assert.IsType<ChangePasswordViewModel>(view.Model);
        Assert.Equal("/", model.ReturnUrl);
    }

    [Fact]
    public async Task ChangePassword_InvalidSubmission_PreservesLocalReturnUrlForCancelNavigation()
    {
        var (controller, _, _, _, _) = await CreateAsync();
        controller.ModelState.AddModelError(nameof(ChangePasswordViewModel.CurrentPassword), "required");

        var result = await controller.ChangePassword(
            new ChangePasswordViewModel { ReturnUrl = "/admin" }, CancellationToken.None);

        var view = Assert.IsType<ViewResult>(result);
        var model = Assert.IsType<ChangePasswordViewModel>(view.Model);
        Assert.Equal("/admin", model.ReturnUrl);
    }

    [Fact]
    public async Task ForgotAndResetPassword_ExternalReturnUrl_IsNotPropagated()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        await SeedUserAsync(users, "safe@example.com");

        await controller.ForgotPassword(new ForgotPasswordViewModel
        {
            Email = "safe@example.com",
            ReturnUrl = "https://attacker.example/steal",
        }, CancellationToken.None);
        var token = sender.TakeToken();

        var result = await controller.ResetPassword(new ResetPasswordViewModel
        {
            Email = "safe@example.com",
            Token = token,
            NewPassword = "NewPass!2026x",
            ReturnUrl = "https://attacker.example/steal",
        }, CancellationToken.None);

        var redirect = Assert.IsType<RedirectToActionResult>(result);
        Assert.Equal("/", redirect.RouteValues?["returnUrl"]);
    }

    [Fact]
    public async Task EmailConfirmation_ConsumesPurposeBoundToken()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "confirm@example.com", emailConfirmed: false);
        controller.HttpContext.User = Principal(user.Id);

        var begin = await controller.SendEmailConfirmation(CancellationToken.None);
        Assert.IsType<RedirectToActionResult>(begin);
        var token = sender.TakeToken();
        var consume = await controller.ConfirmEmail(
            new ConfirmEmailViewModel { Token = token }, CancellationToken.None);

        Assert.IsType<RedirectToActionResult>(consume);
        Assert.True((await users.FindByIdAsync(user.Id))!.EmailConfirmed);
    }

    [Fact]
    public async Task ChangeEmail_RequiresConfirmedEmailAndCurrentPassword_ThenChangesOnTokenConsumption()
    {
        var (controller, _, sender, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "old@example.com");
        controller.HttpContext.User = Principal(user.Id);

        var begin = await controller.ChangeEmail(new ChangeEmailViewModel
        {
            NewEmail = "new@example.com",
            CurrentPassword = "Passw0rd!1234",
            ReturnUrl = "/me",
        }, CancellationToken.None);
        Assert.IsType<RedirectToActionResult>(begin);
        var current = sender.TakeToken();
        var token = sender.TakeToken();

        var consume = await controller.ConfirmEmailChange(new ConfirmEmailChangeViewModel
        {
            NewEmail = "new@example.com",
            CurrentToken = current,
            Token = token,
            ReturnUrl = "/me",
        }, CancellationToken.None);

        var redirect = Assert.IsType<RedirectResult>(consume);
        Assert.Equal("/me", redirect.Url);
        var reloaded = await users.FindByIdAsync(user.Id);
        Assert.Equal("new@example.com", reloaded!.Email);
        Assert.True(reloaded.EmailConfirmed);
        Assert.Equal([user.Id], revoker.RevokedUsers);
    }

    [Fact]
    public async Task PanelEmailChange_RejectsAnotherSessionBeforeIssuingToken()
    {
        var (controller, _, sender, _, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "signed-in@example.com");
        controller.HttpContext.User = Principal(user.Id);
        controller.Request.Headers.Accept = "application/json";
        controller.Request.Headers["X-Panda-Account-Subject"] = "other-session";

        var result = await controller.ChangeEmail(new ChangeEmailViewModel
        {
            NewEmail = "new@example.com",
            CurrentPassword = "Passw0rd!1234",
        }, CancellationToken.None);

        Assert.Equal(409, Assert.IsType<ObjectResult>(result).StatusCode);
        Assert.Empty(sender.Messages);
    }

    [PostgresFact]
    public async Task AssistedEmailRecoveryRequiresAnAddressBoundAdminGrantAndRevokesTheOldToken()
    {
        const string oldEmail = "original@example.test";
        const string newEmail = "recovered@example.test";
        const string name = "recover-target";
        const string route = "/account/recover-email";
        const string relyingParty = "recovery-relying-party";
        var sender = new StubEmailSender();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
            services.AddSingleton<IEmailSender>(sender));

        string subject;
        string? passwordHash;
        using (var setup = fixture.Host.Services.CreateScope())
        {
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            var user = new PandaUser { Audience = AccountAudience.Platform, UserName = name, Email = oldEmail, EmailConfirmed = true };
            Assert.True((await users.CreateAsync(user, fixture.AdminPassword)).Succeeded);
            subject = user.Id;
            passwordHash = user.PasswordHash;
        }

        await fixture.RegisterClientAsync(relyingParty);
        using var userBrowser = fixture.Browser();
        var existing = await fixture.IssueAsync(userBrowser, relyingParty, "openid email", userName: name);
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        using var adminBrowser = fixture.Browser();
        var admin = await fixture.IssueAsync(adminBrowser, PandaAuthAdminApi.ClientId,
            "openid roles " + PandaAuthAdminApi.Scope);
        using (var denied = await RequestRecoveryAsync(null))
        {
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            var required = await denied.Content.ReadFromJsonAsync<JsonElement>();
            Assert.True(required.GetProperty("passwordRequired").GetBoolean());
        }
        Assert.Empty(sender.Messages);

        var wrongGrant = await IssueGrantAsync("someone-else@example.test");
        using (var denied = await RequestRecoveryAsync(wrongGrant))
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Empty(sender.Messages);

        var grant = await IssueGrantAsync(newEmail);
        using (var issued = await RequestRecoveryAsync(grant))
            Assert.Equal(HttpStatusCode.NoContent, issued.StatusCode);
        Assert.True(sender.Messages.TryDequeue(out var mail));
        Assert.Equal(newEmail, mail.Email);
        var proof = Assert.Single(Regex.Matches(mail.Body, @"[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")).Value;
        await using (var before = fixture.Context())
        {
            var persisted = await before.Users.SingleAsync(item => item.Id == subject);
            Assert.Equal(oldEmail, persisted.Email);
            Assert.Equal(passwordHash, persisted.PasswordHash);
        }

        using var recipient = fixture.Browser();
        using (var noCsrf = await recipient.PostAsync(route,
            PublicRegistrationProtocolTests.Form(("NewEmail", newEmail), ("Proof", proof))))
            Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);
        using var form = await recipient.GetAsync(route);
        var html = await form.Content.ReadAsStringAsync();
        using var complete = await recipient.PostAsync(route, PublicRegistrationProtocolTests.Form(("NewEmail", newEmail),
            ("Proof", proof), ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(html, "__RequestVerificationToken"))));
        Assert.Equal(HttpStatusCode.Redirect, complete.StatusCode);
        if (complete.Headers.TryGetValues("Set-Cookie", out var cookies))
            Assert.DoesNotContain(cookies, cookie => cookie.StartsWith(LoginSessionService.Scheme + "=", StringComparison.Ordinal));

        using var userInfo = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        userInfo.Headers.Authorization = new("Bearer", existing.GetProperty("access_token").GetString());
        using (var revoked = await userBrowser.SendAsync(userInfo))
            Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);
        await using var after = fixture.Context();
        var recovered = await after.Users.SingleAsync(item => item.Id == subject);
        Assert.Equal(newEmail, recovered.Email);
        Assert.Equal(passwordHash, recovered.PasswordHash);
        Assert.True(recovered.EmailConfirmed);
        Assert.True(sender.Messages.TryDequeue(out var notice));
        Assert.Equal(oldEmail, notice.Email);

        async Task<Guid> IssueGrantAsync(string address)
        {
            await using (var db = fixture.Context())
            {
                var factor = await db.TotpFactors.SingleAsync(item => item.UserId == fixture.UserId);
                factor.LastAcceptedTimeStep = null;
                await db.SaveChangesAsync();
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, "/admin-api/mfa-grants");
            request.Headers.Authorization = new("Bearer", admin.GetProperty("access_token").GetString());
            request.Content = JsonContent.Create(new
            {
                operation = MfaOperations.AdminRecoverEmail, targetId = subject, parameters = new { newEmail = address },
                totpCode = fixture.CurrentTotpCode(), currentPassword = fixture.AdminPassword,
            });
            using var response = await adminBrowser.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("grantId").GetGuid();
        }

        async Task<HttpResponseMessage> RequestRecoveryAsync(Guid? grant)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, PandaAuthAdminApi.UserEmailRecovery(subject));
            request.Headers.Authorization = new("Bearer", admin.GetProperty("access_token").GetString());
            if (grant is { } id) request.Headers.Add(MfaOperationGrantGate.GrantHeader, id.ToString());
            request.Content = JsonContent.Create(new { newEmail });
            return await adminBrowser.SendAsync(request);
        }
    }

    [PostgresTheory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task EmailActivation_RequiresAntiforgeryAndDoesNotIssueLoginCookie(bool hasLegacyName, bool legacyPlatform)
    {
        const string email = "activate@example.test";
        const string start = "/account/activate";
        const string complete = "/account/complete-activation";
        var sender = new StubEmailSender();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.AddSingleton<IEmailSender>(sender);
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string> { ["Auth:EmailLogin:PlatformEnabled"] = "true", ["Auth:EmailLogin:PublicEnabled"] = "true" });

        string subject;
        using (var setup = fixture.Host.Services.CreateScope())
        {
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            var account = new PandaUser
            {
                Email = email, UserName = email, EmailActivationPending = true,
            };
            if (legacyPlatform) account.Audience = AccountAudience.Platform;
            Assert.True((await users.CreateAsync(account, "Temporary!Password123")).Succeeded);
            subject = account.Id;
            if (!hasLegacyName)
            {
                await using var transitional = fixture.Context();
                await transitional.Users.Where(user => user.Id == subject).ExecuteUpdateAsync(update => update
                    .SetProperty(user => user.UserName, (string?)null)
                    .SetProperty(user => user.NormalizedUserName, (string?)null));
                // A distinct historical account may have null legacy values too.
                transitional.Users.Add(new PandaUser());
                await transitional.SaveChangesAsync();
            }
        }
        using var browser = fixture.Browser();
        using (var noCsrf = await browser.PostAsync(start, PublicRegistrationProtocolTests.Form(("Email", email))))
            Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);

        using var startForm = await browser.GetAsync(start + "/");
        var html = await startForm.Content.ReadAsStringAsync();
        Assert.Contains(start, html);
        using var sent = await browser.PostAsync(start, PublicRegistrationProtocolTests.Form(
            ("Email", email), ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(html, "__RequestVerificationToken"))));
        Assert.Equal(HttpStatusCode.Redirect, sent.StatusCode);
        Assert.Equal(complete, sent.Headers.Location!.OriginalString);
        var proof = sender.TakeToken();

        using var setPassword = await browser.GetAsync(complete);
        var form = await setPassword.Content.ReadAsStringAsync();
        Assert.Contains(complete, form);
        using var activated = await browser.PostAsync(complete, PublicRegistrationProtocolTests.Form(
            ("Email", email), ("Token", proof), ("NewPassword", "Activated!Pass123"),
            ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(form, "__RequestVerificationToken"))));
        Assert.Equal(HttpStatusCode.Redirect, activated.StatusCode);
        var loginPath = legacyPlatform ? "/account/login" : "/account/public/login";
        Assert.StartsWith(loginPath, activated.Headers.Location!.OriginalString);
        if (activated.Headers.TryGetValues("Set-Cookie", out var cookies))
            Assert.DoesNotContain(cookies, cookie => cookie.StartsWith("PandaAuth.", StringComparison.Ordinal));

        using var verification = fixture.Host.Services.CreateScope();
        var store = verification.ServiceProvider.GetRequiredService<UserService>();
        var user = (await store.FindByIdAsync(subject))!;
        Assert.Equal(hasLegacyName ? email : null, user.UserName);
        Assert.Equal(hasLegacyName ? email.ToUpperInvariant() : null, user.NormalizedUserName);
        Assert.True(user.EmailConfirmed);
        Assert.False(user.EmailActivationPending);
        Assert.True(await store.CheckPasswordAsync(user, "Activated!Pass123"));

        using var loginPage = await browser.GetAsync(activated.Headers.Location);
        var loginHtml = await loginPage.Content.ReadAsStringAsync();
        using var login = await browser.PostAsync(loginPath + "/email", PublicRegistrationProtocolTests.Form(
            ("UserName", email), ("Password", "Activated!Pass123"),
            ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(loginHtml, "__RequestVerificationToken"))));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.Contains(login.Headers.GetValues("Set-Cookie"),
            cookie => cookie.StartsWith((legacyPlatform ? LoginSessionService.Scheme : LoginSessionService.PublicScheme) + "=", StringComparison.Ordinal));
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PanelEmailChange_HttpRequiresSignedInCookieAndAntiforgeryForBothWrites(bool account)
    {
        var prefix = account ? "/account/public/" : "/account/";
        var start = prefix + "change-email";
        var confirm = prefix + "confirm-email-change";
        var client = account ? "panda-account-web" : "email-panel-test";
        const string email = "new@example.test";
        const string previous = "security-admin@example.test";
        var sender = new StubEmailSender();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services => services.AddSingleton<IEmailSender>(sender),
            settings: account ? new Dictionary<string, string>
            {
                [AccountAdmission.UnifiedConfigurationKey] = "true",
                ["Auth:EmailLogin:AccountWebEnabled"] = "true",
                [LoginSessionService.AccountSsoKey] = "true",
                [PandaAuthSessionApi.SharedLogoutEnabled] = "true"
            } : null);
        await fixture.RegisterClientAsync(client, publicClient: account);
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();

        using (var anonymous = await browser.SendAsync(PanelRequest(HttpMethod.Get, start)))
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        var tokens = await fixture.IssueAsync(browser, client, userName: account ? previous : "security-admin");
        using var other = fixture.Browser();
        var separate = account ? await fixture.IssueAsync(other, client, userName: previous) : default;
        using (var legacy = await browser.GetAsync(account ? start + "?subject=" + fixture.UserId : start))
        {
            Assert.Equal(HttpStatusCode.OK, legacy.StatusCode);
            Assert.Equal("text/html", legacy.Content.Headers.ContentType?.MediaType);
        }
        using var admissionResponse = await browser.SendAsync(PanelRequest(HttpMethod.Get, start));
        Assert.Equal(HttpStatusCode.OK, admissionResponse.StatusCode);
        Assert.True(admissionResponse.Headers.CacheControl?.NoStore);
        var admission = await admissionResponse.Content.ReadFromJsonAsync<JsonElement>();
        var csrf = admission.GetProperty("token").GetString();
        Assert.False(string.IsNullOrEmpty(csrf));
        using (var missingCsrf = await browser.SendAsync(PanelRequest(HttpMethod.Post, start, "CurrentPassword", fixture.AdminPassword)))
            Assert.Equal(HttpStatusCode.BadRequest, missingCsrf.StatusCode);
        Assert.Empty(sender.Messages);
        using (var missingCode = await browser.SendAsync(PanelRequest(HttpMethod.Post, start, "CurrentPassword", fixture.AdminPassword, csrf)))
        {
            Assert.Equal(HttpStatusCode.BadRequest, missingCode.StatusCode);
            Assert.Equal("totp_invalid", (await missingCode.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        }
        Assert.Empty(sender.Messages);
        // Login consumed the current step. Use the next accepted step without resetting replay protection.
        var freshCode = fixture.CurrentTotpCode(DateTimeOffset.UtcNow.AddSeconds(30));
        using (var sent = await browser.SendAsync(PanelRequest(HttpMethod.Post, start, "CurrentPassword", fixture.AdminPassword, csrf, freshCode)))
            Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);
        var token = sender.TakeToken();
        using (var missingCsrf = await browser.SendAsync(PanelRequest(HttpMethod.Post, confirm, "Token", token)))
            Assert.Equal(HttpStatusCode.BadRequest, missingCsrf.StatusCode);
        using (var completed = await browser.SendAsync(PanelRequest(HttpMethod.Post, confirm, "Token", token, csrf)))
            Assert.Equal(HttpStatusCode.NoContent, completed.StatusCode);
        using (var signedOut = await browser.SendAsync(PanelRequest(HttpMethod.Get, start)))
            Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);

        if (account)
        {
            using var scope = fixture.Host.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            Assert.Null(await users.FindByVerifiedEmailAsync(previous, default));
            Assert.Equal(fixture.UserId, (await users.FindByVerifiedEmailAsync(email, default))?.Id);
            using var refresh = await UnifiedAccountAdmissionTests.RefreshAsync(browser, client, tokens);
            Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
            Assert.Equal("invalid_grant", (await refresh.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
            using var info = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
            info.Headers.Authorization = new("Bearer", separate.GetProperty("access_token").GetString());
            using var rejected = await other.SendAsync(info);
            Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
            using var silent = await other.GetAsync(UnifiedAccountAdmissionTests.AuthorizeUrl(client) + "&prompt=none");
            Assert.Equal(HttpStatusCode.Redirect, silent.StatusCode);
            Assert.Contains("error=login_required", silent.Headers.Location!.OriginalString);
            var current = await fixture.IssueAsync(browser, client, "openid roles email offline_access", userName: email);
            var claims = await UnifiedAccountAdmissionTests.GetUserInfoAsync(browser, current);
            Assert.Equal(fixture.UserId, claims.GetProperty("sub").GetString());
            Assert.Equal(email, claims.GetProperty("email").GetString());
        }

        HttpRequestMessage PanelRequest(HttpMethod method, string path, string? field = null, string? value = null, string? csrfToken = null, string? totp = null)
        {
            var request = new HttpRequestMessage(method, path);
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Add("X-Requested-With", "XMLHttpRequest");
            if (field is not null)
            {
                request.Headers.Add("X-Panda-Account-Subject", fixture.UserId);
                var fields = new Dictionary<string, string> { ["NewEmail"] = email, [field] = value! };
                if (totp is not null) fields["TotpCode"] = totp;
                request.Content = new FormUrlEncodedContent(fields);
            }
            if (csrfToken is not null) request.Headers.Add("RequestVerificationToken", csrfToken);
            return request;
        }
    }

    [PostgresFact]
    public async Task PublicEmailChangeUsesPublicSessionAndPreservesSubject()
    {
        var current = string.Empty;
        const string oldEmail = "public-current@example.test";
        const string newEmail = "public-new@example.test";
        const string password = "Public!CurrentPassword123";
        const string start = "/account/public/change-email";
        const string confirm = "/account/public/confirm-email-change";
        var sender = new StubEmailSender();
        var clock = new AccountVerificationServiceTests.FakeTimeProvider { Now = DateTimeOffset.UtcNow };
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.AddSingleton<IEmailSender>(sender).AddSingleton<TimeProvider>(clock),
            new Dictionary<string, string> { ["Auth:EmailLogin:PublicEnabled"] = "true" });
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var account = new PandaUser { UserName = oldEmail, Email = oldEmail, EmailConfirmed = true, Audience = AccountAudience.Public };
        Assert.True((await users.CreateAsync(account, password)).Succeeded);

        using var browser = fixture.Browser();
        using (var unauthenticated = await browser.SendAsync(Request(HttpMethod.Get, start)))
            Assert.Equal(HttpStatusCode.Unauthorized, unauthenticated.StatusCode);
        await SignInAsync(browser, oldEmail, HttpStatusCode.Redirect);

        using (var platform = await browser.SendAsync(Request(HttpMethod.Get, "/account/change-email")))
            Assert.Equal(HttpStatusCode.Unauthorized, platform.StatusCode);
        using (var unsafeSource = await browser.GetAsync(start + "?subject=" + account.Id + "&source=https://outside.invalid"))
        {
            var page = await unsafeSource.Content.ReadAsStringAsync();
            Assert.Contains("https://account.pandacloud.cc/me/security", page);
            Assert.DoesNotContain("outside.invalid", page);
        }
        using var admission = await browser.SendAsync(Request(HttpMethod.Get, start));
        admission.EnsureSuccessStatusCode();
        var csrf = (await admission.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
        using (var absentCsrf = await browser.SendAsync(Request(HttpMethod.Post, start, "CurrentPassword", password)))
            Assert.Equal(HttpStatusCode.BadRequest, absentCsrf.StatusCode);
        using (var initiated = await browser.SendAsync(Request(HttpMethod.Post, start, "CurrentPassword", password, csrf)))
            Assert.Equal(HttpStatusCode.NoContent, initiated.StatusCode);
        current = sender.TakeToken();
        var proof = sender.TakeToken();
        Assert.Equal(oldEmail, (await users.FindByIdAsync(account.Id))!.Email);
        using (var wrongSubject = Request(HttpMethod.Post, confirm, "Token", proof, csrf))
        {
            wrongSubject.Headers.Remove("X-Panda-Account-Subject");
            wrongSubject.Headers.Add("X-Panda-Account-Subject", fixture.UserId);
            using var denied = await browser.SendAsync(wrongSubject);
            Assert.Equal(HttpStatusCode.Conflict, denied.StatusCode);
        }
        using (var completed = await browser.SendAsync(Request(HttpMethod.Post, confirm, "Token", proof, csrf)))
        {
            Assert.Equal(HttpStatusCode.NoContent, completed.StatusCode);
            Assert.Contains(completed.Headers.GetValues("Set-Cookie"),
                cookie => cookie.StartsWith(LoginSessionService.PublicScheme + "=", StringComparison.Ordinal));
        }
        using (var signedOut = await browser.SendAsync(Request(HttpMethod.Get, start)))
            Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);

        using var fresh = fixture.Browser();
        await SignInAsync(fresh, oldEmail, HttpStatusCode.OK);
        await SignInAsync(fresh, newEmail, HttpStatusCode.Redirect);
        var recovered = await users.FindByIdAsync(account.Id);
        Assert.Equal(newEmail, recovered!.Email);
        Assert.True(recovered.EmailConfirmed);

        Assert.True(sender.Messages.TryDequeue(out var notice));
        Assert.Equal(oldEmail, notice.Email);
        using var profilePage = await fresh.GetAsync(start + "?subject=" + account.Id + "&source=profile");
        var form = await profilePage.Content.ReadAsStringAsync();
        Assert.Contains("https://account.pandacloud.cc/me/profile", form);
        const string nextEmail = "changed-again@example.test";
        clock.Now = clock.Now.AddMinutes(2);
        using var challenge = await fresh.PostAsync(start, PublicRegistrationProtocolTests.Form(
            ("NewEmail", nextEmail), ("CurrentPassword", password), ("TargetSubject", account.Id),
            ("FromProfile", PublicRegistrationProtocolTests.Field(form, "FromProfile")),
            ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(form, "__RequestVerificationToken"))));
        var confirmation = await challenge.Content.ReadAsStringAsync();
        Assert.Contains("https://account.pandacloud.cc/me/profile", confirmation);
        Assert.Equal(newEmail, (await users.FindByIdAsync(account.Id))!.Email);
        using var done = await fresh.PostAsync(confirm, PublicRegistrationProtocolTests.Form(
            ("NewEmail", nextEmail), ("CurrentToken", sender.TakeToken()), ("Token", sender.TakeToken()), ("TargetSubject", account.Id),
            ("FromProfile", PublicRegistrationProtocolTests.Field(confirmation, "FromProfile")),
            ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(confirmation, "__RequestVerificationToken"))));
        Assert.Contains("returnUrl=%2Fme%2Fprofile", await done.Content.ReadAsStringAsync());
        Assert.Equal(nextEmail, (await users.FindByIdAsync(account.Id))!.Email);
        Assert.True(sender.Messages.TryDequeue(out var secondNotice));
        Assert.Equal(newEmail, secondNotice.Email);

        async Task SignInAsync(HttpClient access, string email, HttpStatusCode expected)
        {
            using var loginPage = await access.GetAsync("/account/public/login");
            var html = await loginPage.Content.ReadAsStringAsync();
            using var response = await access.PostAsync("/account/public/login/email", PublicRegistrationProtocolTests.Form(
                ("UserName", email), ("Password", password),
                ("__RequestVerificationToken", PublicRegistrationProtocolTests.Field(html, "__RequestVerificationToken"))));
            Assert.Equal(expected, response.StatusCode);
        }

        HttpRequestMessage Request(HttpMethod method, string path, string? field = null, string? value = null, string? csrf = null)
        {
            var request = new HttpRequestMessage(method, path);
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Add("X-Requested-With", "XMLHttpRequest");
            if (method == HttpMethod.Post)
            {
                request.Headers.Add("X-Panda-Account-Subject", account.Id);
                request.Content = field == "Token"
                    ? PublicRegistrationProtocolTests.Form(("NewEmail", newEmail), (field, value!), ("CurrentToken", current))
                    : PublicRegistrationProtocolTests.Form(("NewEmail", newEmail), (field!, value!));
            }
            if (csrf is not null) request.Headers.Add("RequestVerificationToken", csrf);
            return request;
        }
    }

    [Fact]
    public async Task PanelEmailChange_RequiresPasswordAndTokenAndRevokesAuthorizations()
    {
        var (controller, _, sender, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "panel@example.com");
        controller.HttpContext.User = Principal(user.Id);
        controller.Request.Headers.Accept = "application/json";
        controller.Request.Headers["X-Panda-Account-Subject"] = user.Id;
        var cancellationToken = CancellationToken.None;

        var wrongPassword = await controller.ChangeEmail(new ChangeEmailViewModel
        {
            NewEmail = "new@example.com",
            CurrentPassword = "invalid",
        }, cancellationToken);
        Assert.IsType<BadRequestObjectResult>(wrongPassword);
        Assert.Empty(sender.Messages);

        var begin = await controller.ChangeEmail(new ChangeEmailViewModel
        {
            NewEmail = "new@example.com",
            CurrentPassword = "Passw0rd!1234",
        }, cancellationToken);
        Assert.IsType<NoContentResult>(begin);
        var current = sender.TakeToken();
        var token = sender.TakeToken();
        Assert.Equal("panel@example.com", (await users.FindByIdAsync(user.Id))!.Email);

        var verification = new ConfirmEmailChangeViewModel { NewEmail = "new@example.com", CurrentToken = current, Token = token };
        controller.Request.Headers["X-Panda-Account-Subject"] = "other-session";
        var wrongSession = await controller.ConfirmEmailChange(verification, cancellationToken);
        Assert.Equal(409, Assert.IsType<ObjectResult>(wrongSession).StatusCode);
        Assert.Empty(revoker.RevokedUsers);

        controller.Request.Headers["X-Panda-Account-Subject"] = user.Id;
        var confirm = await controller.ConfirmEmailChange(verification, cancellationToken);
        Assert.IsType<NoContentResult>(confirm);
        Assert.Equal("new@example.com", (await users.FindByIdAsync(user.Id))!.Email);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.IsType<BadRequestObjectResult>(await controller.ConfirmEmailChange(verification, cancellationToken));
    }

    [Fact]
    public async Task PanelPasswordChange_RequiresMatchingSubjectAndRevokesTokens()
    {
        var (controller, _, _, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "password-panel@example.test");
        controller.HttpContext.User = Principal(user.Id);
        controller.Request.Headers.Accept = "application/json";
        controller.Request.Headers["X-Panda-Account-Subject"] = "other-subject";
        var model = new ChangePasswordViewModel { CurrentPassword = "Passw0rd!1234", NewPassword = "NewPass!2026x" };
        var rejected = await controller.ChangePassword(model, CancellationToken.None);
        Assert.Equal(409, Assert.IsType<ObjectResult>(rejected).StatusCode);
        Assert.Empty(revoker.RevokedUsers);

        controller.Request.Headers["X-Panda-Account-Subject"] = user.Id;
        Assert.IsType<NoContentResult>(await controller.ChangePassword(model, CancellationToken.None));
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, model.NewPassword));
    }

    [Fact]
    public async Task ChangePassword_UnconfirmedAccount_IsRejected()
    {
        var (controller, _, _, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "unconfirmed@example.com", emailConfirmed: false);
        controller.HttpContext.User = Principal(user.Id);

        var result = await controller.ChangePassword(new ChangePasswordViewModel
        {
            CurrentPassword = "Passw0rd!1234",
            NewPassword = "NewPass!2026x",
        }, CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.True(controller.ModelState.ErrorCount > 0);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "Passw0rd!1234"));
        Assert.Empty(revoker.RevokedUsers);
    }

    [Fact]
    public async Task ChangePassword_BreachedPassword_IsRejectedWithoutChange()
    {
        var (controller, provider, _, revoker, users) = await CreateAsync();
        provider.GetRequiredService<StubPwnedChecker>().Outcome = PwnedPasswordOutcome.Breached;
        var user = await SeedUserAsync(users, "breach-change@example.com");
        controller.HttpContext.User = Principal(user.Id);

        var result = await controller.ChangePassword(new ChangePasswordViewModel
        {
            CurrentPassword = "Passw0rd!1234",
            NewPassword = "NewPass!2026x",
        }, CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.Contains("泄露库", controller.ModelState[string.Empty]!.Errors.Single().ErrorMessage);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "Passw0rd!1234"));
        Assert.Empty(revoker.RevokedUsers);
    }

    [Fact]
    public async Task ResetPassword_BreachedPassword_IsRejected_TokenNotConsumed()
    {
        var (controller, provider, sender, revoker, users) = await CreateAsync();
        var checker = provider.GetRequiredService<StubPwnedChecker>();
        checker.Outcome = PwnedPasswordOutcome.Breached;
        var user = await SeedUserAsync(users, "breach-reset@example.com");
        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "breach-reset@example.com" }, CancellationToken.None);
        var token = sender.TakeToken();

        var result = await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "breach-reset@example.com", Token = token, NewPassword = "NewPass!2026x" },
            CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.Contains("泄露库", controller.ModelState[string.Empty]!.Errors.Single().ErrorMessage);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "Passw0rd!1234"));

        // 令牌未被烧掉：检测恢复为干净后，同一令牌完成重置（新请求 = 清空前一次的 ModelState）。
        controller.ModelState.Clear();
        checker.Outcome = PwnedPasswordOutcome.Clean;
        var retry = Assert.IsType<RedirectToActionResult>(await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "breach-reset@example.com", Token = token, NewPassword = "NewPass!2026x" },
            CancellationToken.None));
        Assert.Equal("Login", retry.ActionName);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "NewPass!2026x"));
    }

    [Fact]
    public async Task ResetPassword_ServiceUnavailable_FailOpen_AllowsReset()
    {
        var (controller, provider, sender, _, users) = await CreateAsync();
        provider.GetRequiredService<StubPwnedChecker>().Outcome = PwnedPasswordOutcome.ServiceUnavailable;

        var user = await SeedUserAsync(users, "failopen@example.com");
        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "failopen@example.com" }, CancellationToken.None);
        var token = sender.TakeToken();

        var result = await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "failopen@example.com", Token = token, NewPassword = "NewPass!2026x" },
            CancellationToken.None);

        // 默认失败开放：检测不可用不阻断重置。
        Assert.IsType<RedirectToActionResult>(result);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "NewPass!2026x"));
    }

    [Fact]
    public async Task ResetPassword_WrongCode_Rejected_NothingChanges()
    {
        var (controller, _, sender, revoker, users) = await CreateAsync();
        var user = await SeedUserAsync(users, "reset2@example.com");
        await controller.ForgotPassword(new ForgotPasswordViewModel { Email = "reset2@example.com" }, CancellationToken.None);

        var result = await controller.ResetPassword(
            new ResetPasswordViewModel { Email = "reset2@example.com", Token = "not-the-token", NewPassword = "NewPass!2026x" },
            CancellationToken.None);

        Assert.IsType<ViewResult>(result);
        Assert.True(controller.ModelState.ErrorCount > 0);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "Passw0rd!1234"));
        Assert.Empty(revoker.RevokedUsers);
    }

    private static ClaimsPrincipal Principal(string userId) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, userId)], "test"));
}

internal sealed class NullTempDataProvider : ITempDataProvider
{
    public IDictionary<string, object> LoadTempData(HttpContext context) => new Dictionary<string, object>();

    public void SaveTempData(HttpContext context, IDictionary<string, object> values)
    {
    }
}

internal sealed class StubPwnedChecker : IPwnedPasswordChecker
{
    public PwnedPasswordOutcome Outcome { get; set; } = PwnedPasswordOutcome.Clean;

    public int Calls;

    public Task<PwnedPasswordDecision> CheckAsync(string? password, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        var rejected = Outcome is PwnedPasswordOutcome.Breached;
        return Task.FromResult(new PwnedPasswordDecision(rejected, Outcome));
    }
}
