using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

/// <summary>
/// userinfo 最小披露回归：角色只在客户端申请了 roles scope 时返回。
/// 本文件测的是 **userinfo 的输出侧**（合成一个已含角色的 AT 主体，验证无 scope 时不回显）；
/// **签发侧**（CreatePrincipalAsync 是否把角色写进 AT）见 <see cref="AuthorizationTokenClaimsTests"/>。
/// 两侧都需要守卫：只守输出侧时，未申请 roles 的客户端仍能从 AT 载荷或内省结果读到角色。
/// </summary>
public class AuthorizationUserinfoTests
{
    [Theory]
    [InlineData("current", "en")]
    [InlineData("chinese", "zh-CN")]
    [InlineData("unset", null)]
    [InlineData("unavailable", null)]
    [InlineData("no-opt-in", null)]
    [InlineData("no-scope", null)]
    [InlineData("unknown-client", null)]
    [InlineData("listed-outside-pilot", null)]
    [InlineData("shared-product", "en")]
    [InlineData("multiple-presenters", null)]
    [InlineData("other-context", null)]
    [InlineData("platform", null)]
    [InlineData("unverified", null)]
    [InlineData("activation-pending", null)]
    [InlineData("invalid-value", null)]
    [InlineData("ambiguous-context", null)]
    [InlineData("locked", null)]
    [InlineData("stale", null)]
    public async Task Locale_is_only_the_current_public_accounts_explicit_preference(string mode, string? expected)
    {
        const string locale = JwtRegisteredClaimNames.Locale;
        using var provider = TestUserStoreHost.Create();
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser
        {
            Id = "user-1", UserName = "person", Status = UserStatus.Active,
            Audience = mode == "platform" ? AccountAudience.Platform : AccountAudience.Public,
            EmailConfirmed = mode != "unverified", EmailActivationPending = mode == "activation-pending",
            LockoutEnabled = mode == "locked", LockoutEnd = DateTimeOffset.MaxValue, SecurityStamp = "current"
        };
        db.Users.Add(user);
        if (mode != "unset")
            db.PublicAccountPreferences.Add(new PublicAccountPreferences
            {
                UserId = user.Id, Language = mode switch { "chinese" => "zh-CN", "invalid-value" => "xx", _ => "en" }
            });
        await db.SaveChangesAsync();
        var principal = CreateAccessTokenPrincipal([], mode == "no-scope" ? [Scopes.OpenId] : [Scopes.OpenId, locale]);
        principal.SetPresenters(mode switch
        {
            "multiple-presenters" => [AccountEmailLogin.BambooWeb, "other"],
            "listed-outside-pilot" => ["other"],
            "shared-product" or "unknown-client" => [AccountEmailLogin.OasisSharedWeb],
            _ => [AccountEmailLogin.BambooWeb]
        });
        var identity = Assert.IsType<ClaimsIdentity>(principal.Identity);
        identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human));
        identity.AddClaim(new Claim(PandaAuthClaims.SecurityVersion, mode == "stale" ? "old" : AccountSecurityVersion.From(user)));
        if (mode != "other-context") identity.AddClaim(new Claim(AccountAdmission.PublicLoginContextClaim, "true"));
        if (mode == "ambiguous-context") identity.AddClaim(new Claim(AccountAdmission.PublicLoginContextClaim, "false"));
        identity.AddClaim(new Claim(locale, "untrusted"));
        using var auth = BuildAuthenticationServices(principal, mode == "unavailable" ? null : db);
        var configuration = auth.GetRequiredService<IConfiguration>();
        configuration["Profile:AccountLanguageEnabled"] = (mode != "no-opt-in").ToString();
        configuration["Profile:AccountLanguageClients"] = mode == "unknown-client" ? AccountEmailLogin.BambooWeb :
            $"{AccountEmailLogin.BambooWeb},{AccountEmailLogin.OasisSharedWeb},other";
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        controller.ControllerContext.HttpContext.RequestServices = auth;
        var data = Assert.IsType<Dictionary<string, object?>>(Assert.IsType<OkObjectResult>(await controller.Userinfo()).Value);
        Assert.Equal(user.Id, data[Claims.Subject]);
        Assert.Equal(expected is not null, data.ContainsKey(locale));
        if (expected is not null) Assert.Equal(expected, data[locale]);
        Assert.Equal(expected is null ? 1 : 2, data.Count);
    }

    [Theory]
    [InlineData("panda-account-admin-web", 30, true)]
    [InlineData("panda-account-admin-web", 601, false)]
    [InlineData("panda-account-admin-web", -120, false)]
    [InlineData("panda-account-web", 30, false)]
    public async Task Recent_verification_only_for_current_account_admin(string client, int age, bool expected)
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        principal.SetPresenters([client]);
        var identity = Assert.IsType<ClaimsIdentity>(principal.Identity);
        identity.AddClaims([
            new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human),
            new Claim(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(new PandaUser
                { Id = "user-1", SecurityStamp = "userinfo-test-stamp" })),
            new Claim("amr", "totp"),
            new Claim("panda_mfa_at", DateTimeOffset.UtcNow.AddSeconds(-age).ToUnixTimeSeconds().ToString())
        ]);
        var result = Assert.IsType<OkObjectResult>(await InvokeResultAsync(principal, audience: AccountAudience.Platform));
        var claims = Assert.IsType<Dictionary<string, object?>>(result.Value);
        Assert.Equal(expected, claims.ContainsKey("provisioning_mfa"));
        if (expected) Assert.Equal(true, claims["provisioning_mfa"]);
    }

    [Fact]
    public async Task Oasis_ticket_with_missing_current_security_version_is_rejected()
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        principal.SetPresenters([FirstPartyClients.OasisWeb]);
        AssertInvalidToken(await InvokeResultAsync(principal));
    }

    [Fact]
    public async Task Oasis_ticket_with_current_security_version_is_accepted()
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        principal.SetPresenters([FirstPartyClients.OasisWeb]);
        var version = AccountSecurityVersion.From(new PandaUser { Id = "user-1", SecurityStamp = "userinfo-test-stamp" });
        Assert.IsType<ClaimsIdentity>(principal.Identity).AddClaim(new Claim(PandaAuthClaims.SecurityVersion, version));
        Assert.IsType<OkObjectResult>(await InvokeResultAsync(principal));
    }

    [Fact]
    public async Task Oasis_ticket_with_stale_security_version_is_rejected()
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        principal.SetPresenters([FirstPartyClients.OasisWeb]);
        Assert.IsType<ClaimsIdentity>(principal.Identity).AddClaim(new Claim(PandaAuthClaims.SecurityVersion, "old"));
        AssertInvalidToken(await InvokeResultAsync(principal));
    }

    [Theory]
    [InlineData("admin-web", true, false, "Administrator", true)]
    [InlineData("oasis-web", true, false, null, true)]
    [InlineData("admin-web", false, false, "Administrator", false)]
    [InlineData("admin-web", true, true, "Administrator", false)]
    [InlineData("third-party", true, false, "Administrator", false)]
    public async Task Display_name_is_current_and_limited_to_approved_presenters(
        string presenter, bool profileScope, bool multiplePresenters, string? displayName, bool expected)
    {
        var principal = CreateAccessTokenPrincipal([], profileScope ? [Scopes.OpenId, Scopes.Profile] : [Scopes.OpenId]);
        principal.SetPresenters(multiplePresenters ? [presenter, "other"] : [presenter]);
        var version = AccountSecurityVersion.From(new PandaUser { Id = "user-1", SecurityStamp = "userinfo-test-stamp" });
        Assert.IsType<ClaimsIdentity>(principal.Identity).AddClaim(new Claim(PandaAuthClaims.SecurityVersion, version));
        var result = await InvokeResultAsync(principal, displayName: displayName);
        var response = Assert.IsType<Dictionary<string, object?>>(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Equal(expected, response.TryGetValue("display_name", out var actual));
        if (expected) Assert.Equal(displayName, actual);
    }

    [Fact]
    public async Task Userinfo_WithoutRolesScope_OmitsRoleClaims()
    {
        var response = await InvokeUserinfoAsync([Scopes.OpenId, Scopes.Profile]);

        Assert.True(response.ContainsKey(Claims.Subject));
        Assert.False(response.ContainsKey(Claims.Role));
    }

    [Fact]
    public async Task Userinfo_WithRolesScope_ReturnsRoleClaims()
    {
        var response = await InvokeUserinfoAsync([Scopes.OpenId, Scopes.Profile, Scopes.Roles]);

        Assert.Equal(new[] { "admin", "user" }, Assert.IsType<string[]>(response[Claims.Role]));
    }

    [Fact]
    public async Task Userinfo_WithRolesScopeButNoRoles_OmitsRoleClaims()
    {
        var response = await InvokeUserinfoAsync([], [Scopes.OpenId, Scopes.Roles]);

        Assert.False(response.ContainsKey(Claims.Role));
    }

    [Fact]
    public async Task Openid_Only_Discloses_Subject()
    {
        var response = await InvokeUserinfoAsync([Scopes.OpenId]);
        Assert.Equal(new[] { Claims.Subject }, response.Keys);
    }

    [Fact]
    public async Task Profile_And_Email_Are_Independently_Gated_And_Do_Not_Expand_Database_Data()
    {
        var profile = await InvokeUserinfoAsync([Scopes.OpenId, Scopes.Profile]);
        Assert.Equal("alice", profile[Claims.Name]);
        Assert.False(profile.ContainsKey(PandaAuthClaims.Nickname));
        Assert.False(profile.ContainsKey(Claims.Email));
        var email = await InvokeUserinfoAsync([Scopes.OpenId, Scopes.Email]);
        Assert.Equal("token@example.test", email[Claims.Email]);
        Assert.False(email.ContainsKey(Claims.Name));
        Assert.False(email.ContainsKey(PandaAuthClaims.Nickname));
    }

    [Theory]
    [InlineData(UserStatus.Frozen)]
    [InlineData(UserStatus.Deleted)]
    public async Task Inactive_User_Is_Rejected(UserStatus status)
    {
        var result = await InvokeResultAsync(CreateAccessTokenPrincipal([], [Scopes.OpenId]), status: status);
        AssertInvalidToken(result);
    }

    [Fact]
    public async Task Deleted_Row_Is_Rejected()
        => AssertInvalidToken(await InvokeResultAsync(CreateAccessTokenPrincipal([], [Scopes.OpenId]), seed: false));

    [Theory]
    [InlineData("missing")]
    [InlineData("duplicate")]
    [InlineData("empty")]
    [InlineData("machine")]
    [InlineData("unknown-type")]
    [InlineData("duplicate-type")]
    public async Task Invalid_Subject_Is_Not_Mapped_To_A_Human(string fault)
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        var identity = Assert.IsType<ClaimsIdentity>(principal.Identity);
        if (fault is "missing" or "empty") identity.RemoveClaim(identity.FindFirst(Claims.Subject)!);
        if (fault == "empty") identity.AddClaim(new Claim(Claims.Subject, " "));
        if (fault == "duplicate") identity.AddClaim(new Claim(Claims.Subject, "another-user"));
        if (fault == "machine") identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Machine));
        if (fault == "unknown-type") identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, "unknown"));
        if (fault == "duplicate-type")
        {
            identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human));
            identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Machine));
        }
        AssertInvalidToken(await InvokeResultAsync(principal));
    }

    [Fact]
    public async Task Explicit_Human_And_Legacy_Subjects_Are_Accepted()
    {
        var principal = CreateAccessTokenPrincipal([], [Scopes.OpenId]);
        Assert.IsType<OkObjectResult>(await InvokeResultAsync(principal));
        Assert.IsType<ClaimsIdentity>(principal.Identity).AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human));
        Assert.IsType<OkObjectResult>(await InvokeResultAsync(principal));
    }

    [Fact]
    public async Task Openid_Scope_Is_Required()
    {
        var result = Assert.IsType<ForbidResult>(await InvokeResultAsync(CreateAccessTokenPrincipal([], [Scopes.Profile])));
        Assert.Equal(Errors.InsufficientScope, result.Properties!.Items[OpenIddictServerAspNetCoreConstants.Properties.Error]);
    }

    [Theory]
    [InlineData("public")]
    [InlineData("unified-platform")]
    [InlineData("disabled")]
    [InlineData("separate-logout")]
    [InlineData("not-unified")]
    [InlineData("no-context")]
    [InlineData("duplicate-context")]
    [InlineData("mixed-context")]
    [InlineData("platform-version")]
    [InlineData("tenant-id")]
    [InlineData("tenant-host")]
    [InlineData("no-human")]
    [InlineData("two-presenters")]
    [InlineData("locale")]
    [InlineData("missing-profile")]
    [InlineData("stale")]
    [InlineData("frozen")]
    [InlineData("locked")]
    [InlineData("activation-pending")]
    [InlineData("unverified")]
    public async Task Organization_requires_one_current_shared_public_identity(string mode)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [LoginSessionService.AccountSsoKey] = (mode != "disabled").ToString(),
            [PandaAuthSessionApi.SharedLogoutEnabled] = (mode != "separate-logout").ToString(),
            [AccountAdmission.UnifiedConfigurationKey] = (mode != "not-unified").ToString()
        }).Build();
        using var provider = TestUserStoreHost.Create(configuration: configuration);
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser
        {
            Id = "user-1", UserName = "person", SecurityStamp = "current",
            Status = mode == "frozen" ? UserStatus.Frozen : UserStatus.Active,
            Audience = mode == "unified-platform" ? AccountAudience.Platform : AccountAudience.Public,
            EmailConfirmed = mode != "unverified", EmailActivationPending = mode == "activation-pending",
            LockoutEnabled = mode == "locked", LockoutEnd = DateTimeOffset.MaxValue
        };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var principal = CreateAccessTokenPrincipal(["admin"], mode switch
        {
            "locale" => [Scopes.OpenId, Scopes.Profile, JwtRegisteredClaimNames.Locale],
            "missing-profile" => [Scopes.OpenId],
            _ => [Scopes.OpenId, Scopes.Profile]
        });
        principal.SetPresenters(mode == "two-presenters" ? [OrganizationClient.Id, "other"] : [OrganizationClient.Id]);
        var identity = Assert.IsType<ClaimsIdentity>(principal.Identity);
        if (mode != "no-human") identity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human));
        identity.AddClaim(new Claim(PandaAuthClaims.SecurityVersion, mode == "stale" ? "old" : AccountSecurityVersion.From(user)));
        if (mode != "no-context") identity.AddClaim(new Claim(AccountAdmission.PublicLoginContextClaim, "true"));
        if (mode is "duplicate-context" or "mixed-context")
            identity.AddClaim(new Claim(AccountAdmission.PublicLoginContextClaim, mode == "mixed-context" ? "false" : "true"));
        if (mode == "platform-version") identity.AddClaim(new Claim(AccountAdmission.PlatformAccessVersionClaim, "1"));
        if (mode == "tenant-id") identity.AddClaim(new Claim(PandaAuthClaims.TenantId, "another"));
        if (mode == "tenant-host") identity.AddClaim(new Claim(PandaAuthClaims.TenantHost, "another.example.test"));
        using var auth = BuildAuthenticationServices(principal, db);
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        controller.ControllerContext.HttpContext.RequestServices = auth;
        var result = await controller.Userinfo();
        if (mode is not ("public" or "unified-platform"))
        {
            AssertInvalidToken(result);
            return;
        }
        var data = Assert.IsType<Dictionary<string, object?>>(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Equal(user.Id, data[Claims.Subject]);
        Assert.Equal("alice", data[Claims.Name]);
        Assert.Equal(2, data.Count);
    }

    private static void AssertInvalidToken(IActionResult result)
    {
        var forbidden = Assert.IsType<ForbidResult>(result);
        Assert.Equal(new[] { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme }, forbidden.AuthenticationSchemes);
        Assert.Equal(Errors.InvalidToken, forbidden.Properties!.Items[OpenIddictServerAspNetCoreConstants.Properties.Error]);
    }

    private static Task<Dictionary<string, object?>> InvokeUserinfoAsync(string[] scopes)
        => InvokeUserinfoAsync(["admin", "user"], scopes);

    private static async Task<Dictionary<string, object?>> InvokeUserinfoAsync(string[] roles, string[] scopes)
    {
        var result = await InvokeResultAsync(CreateAccessTokenPrincipal(roles, scopes));
        return Assert.IsType<Dictionary<string, object?>>(Assert.IsType<OkObjectResult>(result).Value);
    }

    private static async Task<IActionResult> InvokeResultAsync(ClaimsPrincipal principal, bool seed = true, UserStatus status = UserStatus.Active, string? displayName = null, AccountAudience audience = AccountAudience.Public)
    {
        using var provider = TestUserStoreHost.Create();
        if (seed)
        {
            var db = provider.GetRequiredService<PandaAuthDbContext>();
            db.Users.Add(new PandaUser { Audience = audience, Id = "user-1", UserName = "database-name", Email = "database@example.test", SecurityStamp = "userinfo-test-stamp", Status = status });
            if (displayName is not null) db.UserProfiles.Add(new UserProfile { UserId = "user-1", DisplayName = displayName, Revision = new string('a', 32) });
            await db.SaveChangesAsync();
        }
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        using var authentication = BuildAuthenticationServices(principal);
        controller.ControllerContext.HttpContext.RequestServices = authentication;
        return await controller.Userinfo();
    }

    /// <summary>还原访问令牌主体的关键部分：sub/name 声明 + scopes（oi_scp）+ 角色声明。</summary>
    private static ClaimsPrincipal CreateAccessTokenPrincipal(string[] roles, string[] scopes)
    {
        var identity = new ClaimsIdentity(
            TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        identity.AddClaim(new Claim(Claims.Subject, "user-1"));
        identity.AddClaim(new Claim(Claims.Name, "alice"));
        identity.AddClaim(new Claim(Claims.Email, "token@example.test"));
        identity.AddClaim(new Claim(PandaAuthClaims.Nickname, "token-nickname"));
        identity.AddClaims(roles.Select(role => new Claim(Claims.Role, role)));
        identity.SetScopes(scopes);

        return new ClaimsPrincipal(identity);
    }

    /// <summary>userinfo 通过 HttpContext.AuthenticateAsync(scheme) 取主体，这里替换认证服务返回票据。</summary>
    private static ServiceProvider BuildAuthenticationServices(ClaimsPrincipal principal, PandaAuthDbContext? preferences = null)
    {
        var services = new ServiceCollection();
        if (preferences is not null) services.AddSingleton(new SelfProfileService(preferences,
            new SecurityEventWriter(preferences, TimeProvider.System), TimeProvider.System));
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Profile:AccountPresentationClients"] = "admin-web,oasis-web" }).Build());
        var ticket = new AuthenticationTicket(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        services.AddSingleton<IAuthenticationService>(new StubAuthenticationService(
            AuthenticateResult.Success(ticket)));
        return services.BuildServiceProvider();
    }

    private sealed class StubAuthenticationService(AuthenticateResult result) : IAuthenticationService
    {
        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme)
            => Task.FromResult(result);

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
            => Task.CompletedTask;

        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
            => Task.CompletedTask;

        public Task SignInAsync(
            HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties)
            => Task.CompletedTask;

        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
            => Task.CompletedTask;
    }
}
