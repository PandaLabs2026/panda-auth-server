using Microsoft.Extensions.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
// 与 Microsoft.AspNetCore.Http.CookieSecurePolicy 同名，用别名消歧：本文件断言的是配置枚举。
using ConfigurationCookieSecurePolicy = PandaAuth.Server.Configuration.CookieSecurePolicy;

namespace PandaAuth.Tests;

public class LoginCookieTests
{
    [Theory]
    [InlineData(false, "missing")]
    [InlineData(false, "wrong")]
    [InlineData(false, "duplicate")]
    [InlineData(true, "missing")]
    [InlineData(true, "wrong")]
    [InlineData(true, "duplicate")]
    public async Task CookieSecurityVersion_IsRequiredExactlyOnceForBothSchemes(bool restricted, string variant)
    {
        using var provider = TestUserStoreHost.Create();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "cookie-version-fixture", TwoFactorEnabled = true };
        await provider.GetRequiredService<UserService>().CreateAsync(user, "Fixture!Password123");
        var scheme = restricted ? LoginSessionService.ReconfigurationScheme : LoginSessionService.Scheme;
        string cookie;
        if (restricted)
        {
            using var issueScope = provider.CreateScope();
            var issue = Context(issueScope.ServiceProvider);
            await issueScope.ServiceProvider.GetRequiredService<LoginSessionService>().SignInForMfaReconfigurationAsync(issue, user);
            cookie = issue.Response.Headers.SetCookie.Single()!.Split(';')[0];
        }
        else cookie = await IssueAsync(provider, user);
        var format = provider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>()
            .Get(scheme).TicketDataFormat;
        var ticket = format.Unprotect(cookie[(scheme.Length + 1)..])!;
        var claims = ticket.Principal.Claims.Where(claim => claim.Type != PandaAuthClaims.SecurityVersion).ToList();
        if (variant == "wrong") claims.Add(new(PandaAuthClaims.SecurityVersion, new string('0', 64)));
        if (variant == "duplicate")
        {
            claims.Add(new(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(user)));
            claims.Add(new(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(user)));
        }
        var principal = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(claims, scheme));
        var malformed = scheme + "=" + format.Protect(new AuthenticationTicket(principal, ticket.Properties, scheme));
        using var verifyScope = provider.CreateScope();
        var context = Context(verifyScope.ServiceProvider, malformed);
        Assert.False((await context.AuthenticateAsync(scheme)).Succeeded);
        Assert.Contains(context.Response.Headers.SetCookie, header => header!.StartsWith(scheme + "=;", StringComparison.Ordinal));
        Assert.DoesNotContain(context.Response.Headers.SetCookie, header => !header!.StartsWith(scheme + "=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task NewAndRotatedCookiesUseTheSameStableIdentityWithoutALegacyName()
    {
        using var provider = TestUserStoreHost.Create();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "legacy-session-label" };
        Assert.True((await provider.GetRequiredService<UserService>().CreateAsync(user, "Fixture!Password123")).Succeeded);
        const string scheme = LoginSessionService.Scheme;
        var format = provider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>()
            .Get(scheme).TicketDataFormat;
        var issued = await IssueAsync(provider, user);
        var ticket = format.Unprotect(issued[(scheme.Length + 1)..])!;
        Assert.Null(ticket.Principal.Identity!.Name);

        var identity = new System.Security.Claims.ClaimsIdentity(ticket.Principal.Claims, scheme);
        identity.AddClaim(new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, "old-cookie-label"));
        var oldCookie = scheme + "=" + format.Protect(new AuthenticationTicket(
            new System.Security.Claims.ClaimsPrincipal(identity), ticket.Properties, scheme));
        using var scope = provider.CreateScope();
        var context = Context(scope.ServiceProvider, oldCookie);
        Assert.True((await context.AuthenticateAsync(scheme)).Succeeded);
        await scope.ServiceProvider.GetRequiredService<LoginSessionService>().MarkMfaAsync(context, MfaClaimTypes.Totp);

        var rotated = context.Response.Headers.SetCookie.Single()!.Split(';')[0];
        var principal = format.Unprotect(rotated[(scheme.Length + 1)..])!.Principal;
        Assert.Null(principal.Identity!.Name);
        Assert.Equal(user.Id, principal.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value);
        Assert.Equal(ticket.Principal.FindFirst(PandaAuthClaims.SsoSessionId)?.Value,
            principal.FindFirst(PandaAuthClaims.SsoSessionId)?.Value);
        Assert.Equal(MfaClaimTypes.Totp, principal.FindFirst(MfaClaimTypes.Method)?.Value);
    }

    [Fact]
    public async Task LegacyCookieWithoutSharedIdentity_RequiresFreshLogin()
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "legacy-session-fixture" };
        await users.CreateAsync(user, "Fixture!Password123");
        var cookie = await IssueAsync(provider, user);
        var format = provider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>()
            .Get(LoginSessionService.Scheme).TicketDataFormat;
        var ticket = format.Unprotect(cookie[(LoginSessionService.Scheme.Length + 1)..])!;
        var legacyPrincipal = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            ticket.Principal.Claims.Where(c => c.Type != PandaAuthClaims.SsoSessionId), LoginSessionService.Scheme));
        var legacyCookie = LoginSessionService.Scheme + "=" + format.Protect(new AuthenticationTicket(legacyPrincipal, ticket.Properties, ticket.AuthenticationScheme));
        using var scope = provider.CreateScope();
        Assert.False((await Context(scope.ServiceProvider, legacyCookie).AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
    }

    [Fact]
    public async Task SharedLogout_RejectsOnlyTheSelectedDeviceCookie()
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "device-fixture" };
        await users.CreateAsync(user, "Fixture!Password123");
        var first = await IssueAsync(provider, user);
        var second = await IssueAsync(provider, user);
        using var scopeA = provider.CreateScope();
        using var scopeB = provider.CreateScope();
        var loginA = await Context(scopeA.ServiceProvider, first).AuthenticateAsync(LoginSessionService.Scheme);
        var loginB = await Context(scopeB.ServiceProvider, second).AuthenticateAsync(LoginSessionService.Scheme);
        var sidA = loginA.Principal!.FindFirst(PandaAuthClaims.SsoSessionId)!.Value;
        var sidB = loginB.Principal!.FindFirst(PandaAuthClaims.SsoSessionId)!.Value;
        Assert.NotEqual(sidA, sidB);
        Assert.True(Guid.TryParseExact(sidA, "N", out _));
        await provider.GetRequiredService<PandaAuth.Server.Features.SessionState.SessionRevocationService>()
            .RevokeAsync(PandaAuthSessionApi.SsoPartition, sidA, default);
        using var verification = provider.CreateScope();
        Assert.False((await Context(verification.ServiceProvider, first).AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
        using var otherDevice = provider.CreateScope();
        Assert.True((await Context(otherDevice.ServiceProvider, second).AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
    }

    [Fact]
    public async Task RealCookieRoundTrip_RejectsLegacyCookieName_AndPasswordResetInvalidatesTicket()
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "alice" };
        await users.CreateAsync(user, "Strong!Pass123");
        var cookie = await IssueAsync(provider, user);

        Assert.StartsWith("PandaAuth.Login.v2=", cookie);
        using (var scope = provider.CreateScope())
        {
            var context = Context(scope.ServiceProvider, cookie);
            var result = await context.AuthenticateAsync(LoginSessionService.Scheme);
            Assert.True(result.Succeeded);
            Assert.Equal(user.Id, result.Principal!.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)!.Value);
        }
        using (var scope = provider.CreateScope())
        {
            var legacy = Context(scope.ServiceProvider, cookie.Replace("PandaAuth.Login.v2=", "PandaAuth.Login="));
            Assert.False((await legacy.AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
        }
        await users.ReplacePasswordAsync(user, "Changed!Pass123");
        using (var scope = provider.CreateScope())
        {
            var context = Context(scope.ServiceProvider, cookie);
            Assert.False((await context.AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
        }
    }

    [Theory]
    [InlineData(UserStatus.Frozen)]
    [InlineData(UserStatus.Deleted)]
    public async Task NonActiveAccountCannotReuseExistingCookie(UserStatus status)
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "alice" };
        await users.CreateAsync(user, "Strong!Pass123");
        var cookie = await IssueAsync(provider, user);
        user.Status = status;
        await users.UpdateAsync(user);
        using var scope = provider.CreateScope();
        Assert.False((await Context(scope.ServiceProvider, cookie).AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
    }

    [Fact]
    public async Task MarkMfaAsync_ReissuesTicketWithTotpMethodAndTimestamp()
    {
        var clock = new AuthenticationClock();
        using var provider = TestUserStoreHost.Create(clock: clock);
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "alice" };
        await users.CreateAsync(user, "Strong!Pass123");
        var cookie = await IssueAsync(provider, user);

        var authenticatedAt = clock.GetUtcNow().ToUnixTimeSeconds();
        clock.Advance(TimeSpan.FromMinutes(2));

        using var scope = provider.CreateScope();
        var context = Context(scope.ServiceProvider, cookie);
        var initial = await context.AuthenticateAsync(LoginSessionService.Scheme);
        Assert.True(initial.Succeeded);
        var originalSid = initial.Principal!.FindFirst(PandaAuthClaims.SsoSessionId)!.Value;
        await scope.ServiceProvider.GetRequiredService<LoginSessionService>()
            .MarkMfaAsync(context, MfaClaimTypes.Totp);
        var renewedCookie = context.Response.Headers.SetCookie.Single()!.Split(';')[0];

        using var verificationScope = provider.CreateScope();
        var verification = await Context(verificationScope.ServiceProvider, renewedCookie)
            .AuthenticateAsync(LoginSessionService.Scheme);
        Assert.Equal(MfaClaimTypes.Totp, verification.Principal!.FindFirst(MfaClaimTypes.Method)!.Value);
        Assert.Equal(originalSid, verification.Principal.FindFirst(PandaAuthClaims.SsoSessionId)!.Value);
        Assert.True(long.TryParse(verification.Principal.FindFirst(MfaClaimTypes.VerifiedAt)!.Value, out _));
        Assert.Equal(authenticatedAt.ToString(System.Globalization.CultureInfo.InvariantCulture),
            verification.Principal.FindFirst(LoginSessionService.AuthenticatedAtClaim)!.Value);
        var principal = await TestUserStoreHost.CreateAuthorizationController(provider)
            .CreatePrincipalAsync(user, [OpenIddict.Abstractions.OpenIddictConstants.Scopes.OpenId], verification.Principal);
        Assert.Equal(authenticatedAt.ToString(System.Globalization.CultureInfo.InvariantCulture),
            principal.FindFirst(OpenIddict.Abstractions.OpenIddictConstants.Claims.AuthenticationTime)!.Value);
    }

    [Fact]
    public async Task MfaEvidence_TracksTheLatestEventOnlyOnTheOriginalLogin()
    {
        var clock = new AuthenticationClock();
        using var provider = TestUserStoreHost.Create(clock: clock);
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "editor" };
        await provider.GetRequiredService<UserService>().CreateAsync(user, "Strong!Pass123");
        var first = await IssueAsync(provider, user);
        var other = await IssueAsync(provider, user);

        async Task<string> Mark(string cookie, string method)
        {
            using var scope = provider.CreateScope();
            var context = Context(scope.ServiceProvider, cookie);
            await scope.ServiceProvider.GetRequiredService<LoginSessionService>().MarkMfaAsync(context, method);
            return context.Response.Headers.SetCookie.Single()!.Split(';')[0];
        }

        async Task<System.Security.Claims.ClaimsPrincipal> Principal(string cookie)
        {
            using var scope = provider.CreateScope();
            var session = await Context(scope.ServiceProvider, cookie).AuthenticateAsync(LoginSessionService.Scheme);
            Assert.True(session.Succeeded);
            return await TestUserStoreHost.CreateAuthorizationController(provider)
                .CreatePrincipalAsync(user, [OpenIddict.Abstractions.OpenIddictConstants.Scopes.OpenId], session.Principal!);
        }

        var verified = clock.GetUtcNow().ToUnixTimeSeconds();
        var totp = await Mark(first, MfaClaimTypes.Totp);
        var sid = Assert.Single((await Principal(totp)).FindAll(PandaAuthClaims.SsoSessionId)).Value;
        var second = await Principal(other);
        Assert.NotEqual(sid, Assert.Single(second.FindAll(PandaAuthClaims.SsoSessionId)).Value);
        Assert.Empty(second.FindAll(MfaClaimTypes.VerifiedAt));
        Assert.Empty(second.FindAll(MfaClaimTypes.Method));

        var window = TimeSpan.FromMinutes(10);
        foreach (var age in new[] { -1, 0, 599, 600, 601 })
        {
            var issued = await Principal(totp);
            Assert.Equal(MfaClaimTypes.Totp, Assert.Single(issued.FindAll(MfaClaimTypes.Method)).Value);
            Assert.Equal(verified.ToString(System.Globalization.CultureInfo.InvariantCulture),
                Assert.Single(issued.FindAll(MfaClaimTypes.VerifiedAt)).Value);
            var now = DateTimeOffset.FromUnixTimeSeconds(verified + age);
            Assert.Equal(age is >= 0 and <= 600, RecentMfaRequirement.HasValidMfa(issued, now, window));
        }

        clock.Advance(TimeSpan.FromSeconds(60));
        var recovery = await Principal(await Mark(totp, MfaClaimTypes.RecoveryCode));
        Assert.Equal(sid, Assert.Single(recovery.FindAll(PandaAuthClaims.SsoSessionId)).Value);
        Assert.Equal(MfaClaimTypes.RecoveryCode, Assert.Single(recovery.FindAll(MfaClaimTypes.Method)).Value);
        Assert.Equal((verified + 60).ToString(System.Globalization.CultureInfo.InvariantCulture),
            Assert.Single(recovery.FindAll(MfaClaimTypes.VerifiedAt)).Value);
        // The general MFA helper alone cannot establish a recent TOTP event.
        Assert.True(RecentMfaRequirement.HasValidMfa(recovery, clock.GetUtcNow(), window));
    }

    [Fact]
    public async Task LegacyMfaReconfiguration_UsesSeparateRestrictedCookieScheme()
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "legacy-reconfigure", TwoFactorEnabled = true };
        await users.CreateAsync(user, "Strong!Pass123");

        using var scope = provider.CreateScope();
        var context = Context(scope.ServiceProvider);
        var sessions = scope.ServiceProvider.GetRequiredService<LoginSessionService>();
        await sessions.SignInForMfaReconfigurationAsync(context, user);
        var cookie = context.Response.Headers.SetCookie.Single()!.Split(';')[0];

        using var verificationScope = provider.CreateScope();
        var verificationContext = Context(verificationScope.ServiceProvider, cookie);
        var ticket = await verificationContext.AuthenticateAsync(LoginSessionService.ReconfigurationScheme);
        Assert.True(ticket.Succeeded);
        Assert.False((await verificationContext.AuthenticateAsync(LoginSessionService.Scheme)).Succeeded);
        Assert.Equal(user.Id, (await verificationScope.ServiceProvider.GetRequiredService<LoginSessionService>()
            .GetReconfigurationUserAsync(verificationContext))!.Id);
    }

    private static async Task<string> IssueAsync(ServiceProvider provider, PandaUser user)
    {
        using var scope = provider.CreateScope();
        var context = Context(scope.ServiceProvider);
        await scope.ServiceProvider.GetRequiredService<LoginSessionService>().SignInAsync(context, user, false);
        return context.Response.Headers.SetCookie.Single()!.Split(';')[0];
    }

    /// <summary>
    /// CookieSecure=Always 的语义锚点：网关终止 TLS 后回源为 http 时，会话 cookie 仍必须带
    /// Secure 属性（SameAsRequest 会跟随回源协议剥离，auth.appliket.com 实测的缺陷即在此）。
    /// 覆盖登录与 MFA 重配置两个 scheme；默认 SameAsRequest 下 http 回源无 Secure 作为对照。
    /// </summary>
    [Fact]
    public async Task CookieSecurePolicy_ControlsSecureAttributeOnBothSessionSchemes()
    {
        using var always = TestUserStoreHost.Create(
            new PandaAuth.Server.Configuration.AuthOptions { CookieSecure = ConfigurationCookieSecurePolicy.Always });
        var users = always.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "secure-alice", TwoFactorEnabled = true };
        await users.CreateAsync(user, "Strong!Pass123");

        using (var scope = always.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<LoginSessionService>();
            var login = PlainContext(scope.ServiceProvider, "http");
            await sessions.SignInAsync(login, user, false);
            AssertHasSecureAttribute(login, LoginSessionService.Scheme);

            var reconfigure = PlainContext(scope.ServiceProvider, "http");
            await sessions.SignInForMfaReconfigurationAsync(reconfigure, user);
            AssertHasSecureAttribute(reconfigure, LoginSessionService.ReconfigurationScheme);
        }

        using var sameAsRequest = TestUserStoreHost.Create();
        var plainUser = new PandaUser { Audience = AccountAudience.Platform, UserName = "plain-alice" };
        await sameAsRequest.GetRequiredService<UserService>().CreateAsync(plainUser, "Strong!Pass123");
        using (var scope = sameAsRequest.CreateScope())
        {
            var context = PlainContext(scope.ServiceProvider, "http");
            await scope.ServiceProvider.GetRequiredService<LoginSessionService>().SignInAsync(context, plainUser, false);
            // 默认 SameAsRequest 下 http 回源不带 Secure——这正是 fleet 形态必须显式配置 Always 的原因。
            Assert.DoesNotContain("secure", SecureSegments(context, LoginSessionService.Scheme), StringComparer.OrdinalIgnoreCase);
        }
    }

    private static DefaultHttpContext PlainContext(IServiceProvider provider, string scheme)
    {
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Scheme = scheme;
        context.Request.Host = new HostString("localhost");
        return context;
    }

    private static IEnumerable<string> SecureSegments(HttpContext context, string cookieName)
        => context.Response.Headers.SetCookie
            .Single(header => header!.StartsWith(cookieName + "=", StringComparison.Ordinal))!
            .Split(';')
            .Skip(1)
            .Select(attribute => attribute.Trim());

    private static void AssertHasSecureAttribute(HttpContext context, string cookieName)
        => Assert.Contains("secure", SecureSegments(context, cookieName), StringComparer.OrdinalIgnoreCase);

    private static DefaultHttpContext Context(IServiceProvider provider, string? cookie = null)
    {
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("localhost");
        context.Request.Path = "/connect/authorize";
        if (cookie is not null) context.Request.Headers.Cookie = cookie;
        return context;
    }

    [Theory]
    [InlineData(AccountAudience.Public, "panda-account-admin-web")]
    [InlineData(AccountAudience.Platform, "panda-account-web")]
    public async Task AccountSsoReusesValidatedIdentityAndRevokesReplacedDeviceOnly(
        AccountAudience source, string targetClient)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:EmailLogin:AccountWebEnabled"] = "true",
            ["Auth:EmailLogin:AccountAdminEnabled"] = "true",
        }).Build();
        using var provider = TestUserStoreHost.Create(configuration: config);
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "member",
            Email = "member@example.test", EmailConfirmed = true, PlatformAccessVersion = 7 };
        var second = new PandaUser { Audience = AccountAudience.Platform, UserName = "other",
            Email = "other@example.test", EmailConfirmed = true };
        var users = provider.GetRequiredService<UserService>();
        Assert.True((await users.CreateAsync(user)).Succeeded);
        Assert.True((await users.CreateAsync(second)).Succeeded);
        var sourceScheme = LoginSessionService.SchemeFor(source);
        var target = source == AccountAudience.Public ? AccountAudience.Platform : AccountAudience.Public;
        var targetScheme = LoginSessionService.SchemeFor(target);
        async Task<string> Issue(PandaUser account, AccountAudience audience, string? previous = null)
        {
            using var scope = provider.CreateScope();
            var context = Context(scope.ServiceProvider, previous);
            await scope.ServiceProvider.GetRequiredService<LoginSessionService>()
                .SignInWithMfaAsync(context, account, MfaClaimTypes.Totp, audience, emailLogin: true);
            return context.Response.Headers.SetCookie.Last()!.Split(';')[0];
        }
        async Task<AuthenticateResult> Resolve(string cookie, string client)
        {
            using var scope = provider.CreateScope();
            var result = await scope.ServiceProvider.GetRequiredService<LoginSessionService>()
                .ForAuthorizationAsync(Context(scope.ServiceProvider, cookie), targetScheme, client);
            return result.Ticket;
        }

        var first = await Issue(user, source);
        var otherDevice = await Issue(user, source);
        var original = await Resolve(first, targetClient);
        Assert.True(original.Succeeded);
        Assert.Equal(sourceScheme, original.Ticket!.AuthenticationScheme);
        Assert.True(AccountAdmission.MatchesPlatformVersion(user, original.Principal));
        Assert.True(original.Principal!.HasClaim(MfaClaimTypes.Method, MfaClaimTypes.Totp));
        Assert.False((await Resolve(first, "unrelated-client")).Succeeded);
        var conflicting = await Issue(second, target);
        Assert.False((await Resolve(first + "; " + conflicting, targetClient)).Succeeded);
        var replacement = await Issue(second, target, first);
        Assert.False((await Resolve(first, targetClient)).Succeeded);
        Assert.True((await Resolve(otherDevice, targetClient)).Succeeded);
        Assert.True((await Resolve(replacement, targetClient)).Principal!.HasClaim(
            System.Security.Claims.ClaimTypes.NameIdentifier, second.Id));
    }

    private sealed class AuthenticationClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow.AddMinutes(-3);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan span) => _now += span;
    }
}
