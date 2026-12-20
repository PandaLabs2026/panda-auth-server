using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Features.SessionState;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class UnifiedAccountAdmissionTests
{
    private const string PublicClient = "unified-public";
    private const string PlatformClient = "unified-platform";
    private const string Scopes = "openid roles email offline_access";

    private static Task<SecurityProtocolFixture> AccountFixtureAsync(string? product = null, bool independentConsole = false, bool independentMade = false,
        Action<IServiceCollection>? configure = null) =>
        SecurityProtocolFixture.CreateAsync(configure, settings: new Dictionary<string, string>
        {
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:Issuer"] = product is "cloud-console-web" or PandaMadeScopes.AdminClient ? PandaMadeScopes.CloudIssuer : "http://localhost/",
            ["Auth:EmailLogin:PandaMadeAdminEnabled"] = (product == PandaMadeScopes.AdminClient).ToString(),
            ["Auth:EmailLogin:CloudConsoleWebEnabled"] = (product == "cloud-console-web").ToString(),
            ["Auth:EmailLogin:AccountWebEnabled"] = "true",
            ["Auth:EmailLogin:BambooWebEnabled"] = (product == "bamboo-web").ToString(),
            ["Auth:EmailLogin:OasisSharedWebEnabled"] = (product == "oasis-shared-web").ToString(),
            ["Auth:EmailLogin:AccountAdminEnabled"] = "true",
            ["Auth:ApplicationGrants:Enforce:pandamade-admin"] = independentMade.ToString(),
            ["Auth:ApplicationGrants:Enforce:cloud-console"] = independentConsole.ToString(),
            ["Auth:ApplicationGrants:AdminShell"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        });

    [PostgresFact]
    public async Task PandaMadeGrantDoesNotNeedPlatformAndCannotReviveAfterRegrant()
    {
        const string client = PandaMadeScopes.AdminClient;
        const string me = "panda-account-web";
        await using var fixture = await AccountFixtureAsync(client, independentMade: true);
        await fixture.RegisterClientAsync(client, PandaMadeScopes.Manage, PandaMadeScopes.Api);
        await fixture.RegisterClientAsync(me, publicClient: true);
        await fixture.EnableTotpAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var store = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        using var browser = fixture.Browser();
        var personal = await fixture.IssueAsync(browser, me, Scopes, userName: "security-admin@example.test");
        using var denied = await browser.GetAsync(AuthorizeUrl(client) + "&prompt=none");
        Assert.Contains("error=access_denied", denied.Headers.Location!.OriginalString);
        var user = (await users.FindByIdAsync(fixture.UserId))!;
        user.Audience = AccountAudience.Public;
        user.PlatformAccessVersion++;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        Assert.True(AccountEmailLogin.ProtectsEmail(scope.ServiceProvider.GetRequiredService<IConfiguration>(), user));
        async Task Change(bool enabled, long version) => Assert.NotNull(await store.ChangeAsync(
            user.Id, ApplicationGrant.PandaMadeAdmin, enabled, version, "operator", default));
        await Change(true, 0);
        var issued = await fixture.IssueAsync(browser, client, "openid profile offline_access pandamade.manage", silent: true);
        var identity = await GetUserInfoAsync(browser, issued);
        Assert.Equal(user.Id, identity.GetProperty("sub").GetString());
        Assert.False(identity.TryGetProperty("role", out _));
        Assert.False(identity.TryGetProperty("account_business_access", out _));
        await Change(false, 1);
        using var probe = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        probe.Headers.Authorization = Bearer(issued);
        using var rejected = await browser.SendAsync(probe);
        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
        await Change(true, 2);
        using var refresh = await RefreshAsync(browser, client, issued);
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Equal(user.Id, (await GetUserInfoAsync(browser, personal)).GetProperty("sub").GetString());
    }

    [PostgresFact]
    public async Task ConsoleGrantIsIndependentOfPlatformAndAccountShellAndCannotReviveOldTokens()
    {
        const string console = "cloud-console-web";
        const string me = "panda-account-web";
        await using var fixture = await AccountFixtureAsync(console, independentConsole: true);
        await fixture.RegisterClientAsync(console);
        await fixture.RegisterClientAsync(me, publicClient: true);
        await fixture.EnableTotpAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var roles = scope.ServiceProvider.GetRequiredService<RoleService>();
        var user = (await users.FindByIdAsync(fixture.UserId))!;
        Assert.True((await roles.CreateAsync(new PandaRole { Name = "cloud-admin" })).Succeeded);
        Assert.True((await users.AddToRoleAsync(user, "cloud-admin")).Succeeded);
        var store = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.IdentityAdmin, true, 0, "operator", default));
        using var browser = fixture.Browser();
        var personal = await fixture.IssueAsync(browser, me, Scopes, userName: "security-admin@example.test");
        using var denied = await browser.GetAsync(AuthorizeUrl(console) + "&prompt=none");
        Assert.Contains("error=access_denied", denied.Headers.Location!.OriginalString);

        // The interactive login updated the concurrency stamp in its own request scope.
        user = (await users.FindByIdAsync(fixture.UserId))!;
        user.Audience = AccountAudience.Public;
        user.PlatformAccessVersion++;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        Assert.NotNull(await store.ChangeAsync(user.Id, "cloud-console", true, 0, "operator", default));
        var issued = await fixture.IssueAsync(browser, console, Scopes, silent: true);
        var profile = await GetUserInfoAsync(browser, issued);
        Assert.Equal("cloud-admin", Assert.Single(profile.GetProperty("role").EnumerateArray()).GetString());
        Assert.False(profile.TryGetProperty("account_identity_access", out _));
        Assert.NotNull(await store.ChangeAsync(user.Id, "cloud-console", false, 1, "operator", default));
        using var check = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        check.Headers.Authorization = Bearer(issued);
        using var refused = await browser.SendAsync(check);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.NotNull(await store.ChangeAsync(user.Id, "cloud-console", true, 2, "operator", default));
        using var refresh = await RefreshAsync(browser, console, issued);
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Equal(user.Id, (await GetUserInfoAsync(browser, personal)).GetProperty("sub").GetString());
        var current = await fixture.IssueAsync(browser, console, Scopes, silent: true);
        Assert.Equal(user.Id, (await GetUserInfoAsync(browser, current)).GetProperty("sub").GetString());
    }

    [PostgresTheory]
    [InlineData("bamboo-web", "panda-account-web")]
    [InlineData("panda-account-web", "bamboo-web")]
    public Task BambooSharesVerifiedSubjectAndLogoutWithoutGrantingProductOrAdminRights(string first, string second) =>
        VerifySharedSessionAsync("bamboo-web", first, second);

    [PostgresTheory]
    [InlineData("oasis-shared-web", "panda-account-web")]
    [InlineData("panda-account-web", "oasis-shared-web")]
    public Task OasisSharedWebReusesAccountAndRevokesOnlyLinkedSession(string first, string second) =>
        VerifySharedSessionAsync("oasis-shared-web", first, second);

    [PostgresFact]
    public async Task OasisSharedWebFreshLoginAdvancesVerifiedAuthenticationTimeForTheSamePublicSubject()
    {
        const string oasis = "oasis-shared-web";
        const string account = "panda-account-web";
        const string email = "security-admin@example.test";
        await using var fixture = await AccountFixtureAsync(oasis);
        await fixture.RegisterClientAsync(oasis, publicClient: true);
        await fixture.RegisterClientAsync(account, publicClient: true);
        await using (var db = fixture.Context())
        {
            var user = await db.Users.SingleAsync(user => user.Id == fixture.UserId);
            user.Audience = AccountAudience.Public;
            await db.SaveChangesAsync();
        }
        using var browser = fixture.Browser();
        await fixture.IssueAsync(browser, account, "openid", userName: email);
        var inherited = await fixture.IssueAsync(browser, oasis, "openid", silent: true);
        await Task.Delay(TimeSpan.FromMilliseconds(1100));
        var renewed = await fixture.IssueAsync(browser, oasis, "openid", userName: email, requireFreshLogin: true);

        var keys = new Microsoft.IdentityModel.Tokens.JsonWebKeySet(await browser.GetStringAsync("/.well-known/jwks"));
        var handler = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler { MapInboundClaims = false };
        async Task<long> AuthenticationTimeAsync(JsonElement tokens)
        {
            var jwt = tokens.GetProperty("id_token").GetString()!;
            var validated = await handler.ValidateTokenAsync(jwt, new Microsoft.IdentityModel.Tokens.TokenValidationParameters
            {
                ValidIssuer = "http://localhost/", ValidAudience = oasis, IssuerSigningKeys = keys.GetSigningKeys(),
                ValidateIssuerSigningKey = true, ValidateIssuer = true, ValidateAudience = true,
                ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true,
            });
            Assert.True(validated.IsValid, "Expected a valid signed Oasis ID token.");
            Assert.Equal(fixture.UserId, validated.Claims[Claims.Subject]);
            Assert.Equal("security-nonce", validated.Claims[Claims.Nonce]);
            using var payload = JsonDocument.Parse(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(jwt.Split('.')[1]));
            return payload.RootElement.GetProperty(Claims.AuthenticationTime).GetInt64();
        }
        Assert.True(await AuthenticationTimeAsync(renewed) > await AuthenticationTimeAsync(inherited));
        Assert.False((await GetUserInfoAsync(browser, renewed)).TryGetProperty("provisioning_mfa", out _));
    }

    [PostgresTheory]
    [InlineData("cloud-console-web", "panda-account-web")]
    [InlineData("panda-account-web", "cloud-console-web")]
    public Task CloudConsoleSharesLoginAndLogoutButNotRoleDisclosure(string first, string second) =>
        VerifySharedSessionAsync("cloud-console-web", first, second);

    [PostgresFact]
    public async Task LosingConsoleEligibilityRejectsOldBearerWithoutRevokingPersonalAccess()
    {
        const string console = "cloud-console-web";
        const string me = "panda-account-web";
        await using var fixture = await AccountFixtureAsync(console);
        await fixture.RegisterClientAsync(console);
        await fixture.RegisterClientAsync(me, publicClient: true);
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        var admin = await fixture.IssueAsync(browser, console, Scopes, userName: "security-admin@example.test");
        var personal = await fixture.IssueAsync(browser, me, Scopes, silent: true);
        await using var db = fixture.Context();
        var user = await db.Users.SingleAsync(u => u.Id == fixture.UserId);
        user.Audience = AccountAudience.Public;
        user.PlatformAccessVersion++;
        await db.SaveChangesAsync();
        using var check = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        check.Headers.Authorization = Bearer(admin);
        using var refused = await browser.SendAsync(check);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        using var refresh = await RefreshAsync(browser, console, admin);
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Equal(fixture.UserId, (await GetUserInfoAsync(browser, personal)).GetProperty("sub").GetString());
    }

    [PostgresTheory]
    [InlineData(PandaMadeScopes.AdminClient, "panda-account-web")]
    [InlineData("panda-account-web", PandaMadeScopes.AdminClient)]
    public Task PandaMadeAdminSharesLoginAndLogoutWithoutPlatformRoles(string first, string second) =>
        VerifySharedSessionAsync(PandaMadeScopes.AdminClient, first, second);

    private static async Task VerifySharedSessionAsync(string product, string first, string second)
    {
        await using var fixture = await AccountFixtureAsync(product);
        var logout = new Uri(product == "oasis-shared-web" ? "https://oasis.example/" : "http://localhost/logout");
        foreach (var client in new[] { first, second })
        {
            if (client == PandaMadeScopes.AdminClient)
                await fixture.RegisterClientAsync(client, PandaMadeScopes.Manage, PandaMadeScopes.Api, logoutUri: logout);
            else
                await fixture.RegisterClientAsync(client, publicClient: client != "cloud-console-web", logoutUri: logout);
        }
        static string RequestedScopes(string client) => client == PandaMadeScopes.AdminClient
            ? "openid profile offline_access " + PandaMadeScopes.Manage : Scopes;
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        using var other = fixture.Browser();
        const string email = "security-admin@example.test";
        var original = await fixture.IssueAsync(browser, first, RequestedScopes(first), userName: email);
        var shared = await fixture.IssueAsync(browser, second, RequestedScopes(second), silent: true);
        var separate = await fixture.IssueAsync(other, second, RequestedScopes(second), userName: email);
        foreach (var (client, tokens) in new[] { (first, original), (second, shared) })
        {
            var identity = await GetUserInfoAsync(browser, tokens);
            Assert.Equal(fixture.UserId, identity.GetProperty("sub").GetString());
            if (client == "cloud-console-web")
                Assert.Equal(PandaAuthRoles.Admin, Assert.Single(identity.GetProperty("role").EnumerateArray()).GetString());
            else
                Assert.False(identity.TryGetProperty("role", out _));
            var idToken = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.GetProperty("id_token").GetString());
            Assert.False(idToken.TryGetClaim(PandaAuthPublicRegistration.ResultClaim, out _));
        }
        var hint = original.GetProperty("id_token").GetString()!;
        if (first is "oasis-shared-web" or "cloud-console-web" or PandaMadeScopes.AdminClient)
        {
            using var backchannel = fixture.Browser();
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = first, ["post_logout_redirect_uri"] = logout.AbsoluteUri, ["id_token_hint"] = hint,
            });
            using var ack = await backchannel.PostAsync("/connect/logout", form);
            Assert.Equal(HttpStatusCode.Redirect, ack.StatusCode);
            Assert.Equal(logout.AbsoluteUri, ack.Headers.Location!.OriginalString);
            Assert.Equal("1", Assert.Single(ack.Headers.GetValues("X-Panda-Sso-Revoked")));
            using var denied = await RefreshAsync(browser, second, shared);
            Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        }
        using var result = await browser.GetAsync("/connect/logout?client_id=" + first +
            "&post_logout_redirect_uri=" + Uri.EscapeDataString(logout.AbsoluteUri) +
            "&id_token_hint=" + Uri.EscapeDataString(hint));
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        using var rejected = await RefreshAsync(browser, second, shared);
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = Bearer(shared);
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(fixture.UserId, (await GetUserInfoAsync(other, separate)).GetProperty("sub").GetString());
    }

    [PostgresTheory]
    [InlineData("panda-account-admin-web")]
    [InlineData("panda-account-web")]
    public async Task LogoutRevokesBothAccountClientsOnlyForTheOriginalSession(string logoutClient)
    {
        const string shell = "panda-account-admin-web";
        const string me = "panda-account-web";
        const string email = "security-admin@example.test";
        const string scopes = "openid email offline_access";
        var logout = new Uri("http://localhost/logout");
        await using var fixture = await AccountFixtureAsync();
        await fixture.RegisterClientAsync(me, publicClient: true, logoutUri: logout);
        await fixture.RegisterClientAsync(shell, logoutUri: logout);
        await fixture.EnableTotpAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        Assert.NotNull(await store.ChangeAsync(fixture.UserId, ApplicationGrant.AccountAdmin, true, 0, "operator", default));

        using var browser = fixture.Browser();
        using var other = fixture.Browser();
        var admin = await fixture.IssueAsync(browser, shell, scopes, userName: email);
        var personal = await fixture.IssueAsync(browser, me, scopes, silent: true);
        var independent = await fixture.IssueAsync(other, me, scopes, userName: email);
        var otherAdmin = await fixture.IssueAsync(other, shell, scopes, silent: true);
        var hint = (logoutClient == shell ? admin : personal).GetProperty("id_token").GetString()!;
        var url = "/connect/logout?client_id=" + logoutClient + "&post_logout_redirect_uri=" +
            Uri.EscapeDataString(logout.AbsoluteUri) + "&id_token_hint=" + Uri.EscapeDataString(hint);
        if (logoutClient == shell)
        {
            using var backchannel = fixture.Browser();
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = shell, ["post_logout_redirect_uri"] = logout.AbsoluteUri, ["id_token_hint"] = hint,
            });
            using var ack = await backchannel.PostAsync("/connect/logout", form);
            Assert.Equal(HttpStatusCode.Redirect, ack.StatusCode);
            Assert.Equal(logout.AbsoluteUri, ack.Headers.Location!.OriginalString);
            Assert.Equal("1", Assert.Single(ack.Headers.GetValues("X-Panda-Sso-Revoked")));
            using var rejected = await RefreshAsync(browser, me, personal);
            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
        }
        using var result = await browser.GetAsync(url);
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Equal(logout.AbsolutePath, result.Headers.Location!.AbsolutePath);
        foreach (var (client, tokens) in new[] { (me, personal), (shell, admin) })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
            request.Headers.Authorization = Bearer(tokens);
            using var response = await browser.SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            using var refresh = await RefreshAsync(browser, client, tokens);
            Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
            Assert.Equal("invalid_grant", (await refresh.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
            using var silent = await browser.GetAsync(AuthorizeUrl(client) + "&prompt=none");
            Assert.Contains("error=login_required", silent.Headers.Location!.OriginalString);
        }

        // A delayed end-session redirect must never sign out a different login.
        using var replay = await other.GetAsync(url);
        Assert.Equal(HttpStatusCode.Redirect, replay.StatusCode);
        foreach (var tokens in new[] { independent, otherAdmin })
            Assert.Equal(fixture.UserId, (await GetUserInfoAsync(other, tokens)).GetProperty("sub").GetString());
        await fixture.IssueAsync(other, shell, scopes, silent: true);
    }

    [PostgresFact]
    public async Task SessionMfaEvent_SameSecondReplacementAndSlidingRenewal()
    {
        await using var fixture = await AccountFixtureAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var sessions = scope.ServiceProvider.GetRequiredService<SessionRevocationService>();
        var now = DateTimeOffset.UtcNow;
        var hash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, Guid.NewGuid().ToString("N"));
        Task Record(string? method) => sessions.RecordAsync(new AccountBrowserSession
        {
            SessionIdHash = hash, UserId = fixture.UserId, SecurityVersion = "example",
            ExpiresAt = now.AddHours(1), MfaMethod = method,
            MfaVerifiedAt = method is null ? null : now.ToUnixTimeSeconds(),
            MfaEventVersion = method is null ? null : 1
        }, default);
        await Record(null);
        Assert.Null((await db.AccountBrowserSessions.AsNoTracking().SingleAsync()).MfaEventVersion);
        await Record(MfaClaimTypes.Totp);
        await Record(MfaClaimTypes.RecoveryCode);
        await Record(null);
        var latest = await db.AccountBrowserSessions.AsNoTracking().SingleAsync();
        Assert.Equal(2L, latest.MfaEventVersion);
        Assert.Equal(MfaClaimTypes.RecoveryCode, latest.MfaMethod);
        Assert.Equal(now.ToUnixTimeSeconds(), latest.MfaVerifiedAt);
    }

    [PostgresFact]
    public async Task PublicShellRefreshPreservesOriginalMfaAcrossSilentWorkspaceAuthorization()
    {
        const string shell = "panda-account-admin-web";
        const string workspace = PandaAuthAdminApi.ClientId;
        const string email = "security-admin@example.test";
        var callback = new Uri(AccountIdentityCallbackRegistrationCommand.LoginCallback);
        // Observe only the issuer-side facts, never the serialized tickets or credentials.
        var events = new List<(string Client, string Sid, string Method, string At)>();
        await using var fixture = await AccountFixtureAsync(configure: services =>
            services.AddOpenIddict().AddServer(options =>
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(handler => handler
                    .SetOrder(OpenIddictServerHandlers.GenerateAccessToken.Descriptor.Order - 500)
                    .UseInlineHandler(context =>
                    {
                        if (context.AccessTokenPrincipal is not null && context.Principal is { } principal)
                            events.Add((context.Request.ClientId!,
                                principal.FindAll(PandaAuthClaims.SsoSessionId).Single().Value,
                                principal.FindAll(MfaClaimTypes.Method).Single().Value,
                                principal.FindAll(MfaClaimTypes.VerifiedAt).Single().Value));
                        return default;
                    }))));
        await fixture.RegisterClientAsync(shell);
        await fixture.RegisterClientAsync(workspace, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        await fixture.EnableTotpAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var user = (await users.FindByIdAsync(fixture.UserId))!;
        user.Audience = AccountAudience.Public;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        var grants = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        Assert.NotNull(await grants.ChangeAsync(user.Id, ApplicationGrant.IdentityAdmin, true, 0, "operator", default));
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, shell, "openid email offline_access", userName: email);
        var original = Assert.Single(events);
        Assert.Equal(shell, original.Client);
        Assert.Equal(MfaClaimTypes.Totp, original.Method);
        Assert.True(long.TryParse(original.At, out _));
        await Task.Delay(TimeSpan.FromMilliseconds(1100));
        using var refreshed = await RefreshAsync(browser, shell, tokens);
        refreshed.EnsureSuccessStatusCode();
        var renewed = await refreshed.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(original, events[1]);
        var identity = await fixture.IssueAsync(browser, workspace, "openid roles " + PandaAuthAdminApi.Scope,
            callbackUri: callback, silent: true);
        Assert.False(identity.TryGetProperty("refresh_token", out _));
        Assert.Equal((workspace, original.Sid, original.Method, original.At), events[2]);
        var record = await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>()
            .AccountBrowserSessions.AsNoTracking().SingleAsync();
        Assert.Equal(1L, record.MfaEventVersion);
        Assert.Equal(original.Method, record.MfaMethod);
        Assert.Equal(long.Parse(original.At, System.Globalization.CultureInfo.InvariantCulture), record.MfaVerifiedAt);
        Assert.NotNull(await grants.ChangeAsync(user.Id, ApplicationGrant.IdentityAdmin, false, 1, "operator", default));
        using var denied = await RefreshAsync(browser, shell, renewed);
        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/session");
        request.Headers.Authorization = Bearer(identity);
        using var response = await browser.SendAsync(request);
        Assert.True(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized);
        Assert.Equal(3, events.Count);
    }

    [PostgresFact]
    public async Task EmailSessionSupportsIndependentAdminWorkspacesAndSelectiveRevocation()
    {
        const string shell = "panda-account-admin-web";
        const string me = "panda-account-web";
        const string email = "security-admin@example.test";
        var callback = new Uri(AccountIdentityCallbackRegistrationCommand.LoginCallback);
        await using var fixture = await AccountFixtureAsync();
        await fixture.RegisterClientAsync(me, publicClient: true);
        await fixture.RegisterClientAsync(shell);
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        await fixture.EnableTotpAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var user = (await users.FindByIdAsync(fixture.UserId))!;
        user.Audience = AccountAudience.Public;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        var store = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        async Task Change(string key, bool enabled, long version) =>
            Assert.NotNull(await store.ChangeAsync(user.Id, key, enabled, version, "operator", default));
        using var browser = fixture.Browser();
        var personal = await fixture.IssueAsync(browser, me, "openid email offline_access", userName: email);
        using var denied = await browser.GetAsync(AuthorizeUrl(shell) + "&prompt=none");
        Assert.Contains("error=access_denied", denied.Headers.Location!.OriginalString);
        await Change(ApplicationGrant.IdentityAdmin, true, 0);
        var identityOnly = await fixture.IssueAsync(browser, shell, "openid email offline_access", silent: true);
        var info = await GetUserInfoAsync(browser, identityOnly);
        Assert.False(info.GetProperty("account_business_access").GetBoolean());
        Assert.True(info.GetProperty("account_identity_access").GetBoolean());
        Assert.False(info.TryGetProperty("provisioning_mfa", out _));
        var identity = await fixture.IssueAsync(browser, PandaAuthAdminApi.ClientId,
            "openid roles " + PandaAuthAdminApi.Scope, callbackUri: callback, silent: true);
        async Task<HttpStatusCode> Probe()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/session");
            request.Headers.Authorization = Bearer(identity);
            using var response = await browser.SendAsync(request);
            return response.StatusCode;
        }
        Assert.Equal(HttpStatusCode.OK, await Probe());
        var ordinary = new PandaUser { UserName = "unassigned", Email = "unassigned@example.test" };
        Assert.True((await users.CreateAsync(ordinary)).Succeeded);
        async Task<JsonElement> DirectoryEntry(string id)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, PandaAuthAdminApi.UsersV2 + "?query=" + id);
            request.Headers.Authorization = Bearer(identity);
            using var response = await browser.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var directory = await response.Content.ReadFromJsonAsync<JsonElement>();
            var item = Assert.Single(directory.GetProperty("items").EnumerateArray());
            Assert.Equal(id, item.GetProperty("id").GetString());
            Assert.False(item.TryGetProperty("userName", out _));
            Assert.False(item.TryGetProperty("audience", out _));
            return item;
        }
        await using (var db = fixture.Context())
        {
            foreach (var (status, type, expires) in new[]
            {
                (Statuses.Valid, TokenTypeHints.RefreshToken, 1),
                (Statuses.Valid, TokenTypeHints.RefreshToken, -1),
                (Statuses.Revoked, TokenTypeHints.RefreshToken, 1),
                (Statuses.Valid, TokenTypeHints.AccessToken, 1)
            })
                db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new()
                {
                    Subject = ordinary.Id, Type = type, Status = status,
                    ExpirationDate = DateTime.UtcNow.AddHours(expires), Payload = "sensitive-test-payload"
                });
            db.SecurityEvents.Add(new SecurityEvent
            {
                UserId = ordinary.Id, CreatedAt = DateTimeOffset.UtcNow, EventType = "application.revoked",
                Metadata = "sensitive-test-metadata", IpAddress = "192.0.2.1"
            });
            await db.SaveChangesAsync();
        }
        var entry = await DirectoryEntry(ordinary.Id);
        var security = entry.GetProperty("security");
        Assert.False(security.GetProperty("totpBound").GetBoolean());
        Assert.Equal(0, security.GetProperty("activeSsoSessions").GetInt32());
        Assert.Equal("application.revoked", security.GetProperty("latestEvent").GetString());
        Assert.True(security.GetProperty("latestEventAt").TryGetDateTimeOffset(out _));
        Assert.Equal(4, security.EnumerateObject().Count());
        Assert.DoesNotContain("sensitive-test-", entry.GetRawText());
        Assert.DoesNotContain("192.0.2.1", entry.GetRawText());
        Assert.Empty(entry.GetProperty("applications").EnumerateArray());
        Assert.Empty(entry.GetProperty("identityRoles").EnumerateArray());
        Assert.False(entry.GetProperty("emailConfirmed").GetBoolean());
        entry = await DirectoryEntry(user.Id);
        Assert.Equal(1, entry.GetProperty("security").GetProperty("activeSsoSessions").GetInt32());
        Assert.True(entry.GetProperty("security").GetProperty("totpBound").GetBoolean());
        Assert.Equal(ApplicationGrant.IdentityAdmin, Assert.Single(entry.GetProperty("applications").EnumerateArray()).GetString());
        Assert.Equal(PandaAuthRoles.Admin, Assert.Single(entry.GetProperty("identityRoles").EnumerateArray()).GetString());
        Assert.True(entry.GetProperty("emailConfirmed").GetBoolean());
        // A second browser counts once even after renewal. Stale tickets do not count.
        var sessions = scope.ServiceProvider.GetRequiredService<SessionRevocationService>();
        var second = Guid.NewGuid().ToString("N");
        Task Record(string sid, string version, int hours) => sessions.RecordAsync(new AccountBrowserSession
        {
            UserId = user.Id, SecurityVersion = version, ExpiresAt = DateTimeOffset.UtcNow.AddHours(hours),
            SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, sid)
        }, default);
        var stamp = AccountSecurityVersion.From(user);
        await Record(second, stamp, 1);
        await Record(second, stamp, 2);
        await Record(Guid.NewGuid().ToString("N"), stamp, -1);
        await Record(Guid.NewGuid().ToString("N"), "old-version", 1);
        async Task<int> ActiveSessions() =>
            (await DirectoryEntry(user.Id)).GetProperty("security").GetProperty("activeSsoSessions").GetInt32();
        Assert.Equal(2, await ActiveSessions());
        await sessions.RevokeAsync(PandaAuthSessionApi.SsoPartition, second, default);
        await Record(second, stamp, 3);
        Assert.Equal(1, await ActiveSessions());
        await Change(ApplicationGrant.AccountAdmin, true, 0);
        Assert.False((await GetUserInfoAsync(browser, identityOnly)).GetProperty("account_business_access").GetBoolean());
        var both = await fixture.IssueAsync(browser, shell, "openid email offline_access", silent: true);
        info = await GetUserInfoAsync(browser, both);
        Assert.True(info.GetProperty("account_business_access").GetBoolean());
        Assert.True(info.GetProperty("account_identity_access").GetBoolean());
        await Change(ApplicationGrant.IdentityAdmin, false, 1);
        Assert.Contains(await Probe(), new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden });
        using var refreshed = await RefreshAsync(browser, shell, both);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var remaining = await refreshed.Content.ReadFromJsonAsync<JsonElement>();
        info = await GetUserInfoAsync(browser, remaining);
        Assert.True(info.GetProperty("account_business_access").GetBoolean());
        Assert.False(info.GetProperty("account_identity_access").GetBoolean());
        await Change(ApplicationGrant.AccountAdmin, false, 1);
        using var revoked = await RefreshAsync(browser, shell, remaining);
        Assert.Equal(HttpStatusCode.BadRequest, revoked.StatusCode);
        Assert.Equal(user.Id, (await GetUserInfoAsync(browser, personal)).GetProperty("sub").GetString());
    }

    [PostgresFact]
    public async Task RegisteredCurrentEmailConsumerRejectsBearerFromBeforeEmailChange()
    {
        await using var fixture = await CreateAsync(currentEmailConsumer: PublicClient);
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, PublicClient, Scopes);

        var identity = await GetUserInfoAsync(browser, tokens);
        Assert.Equal(fixture.UserId, identity.GetProperty("sub").GetString());
        Assert.Equal("security-admin@example.test", identity.GetProperty("email").GetString());
        Assert.True(identity.GetProperty("email_verified").GetBoolean());

        using (var scope = fixture.Host.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            var account = (await users.FindByIdAsync(fixture.UserId))!;
            account.Email = "changed@example.test";
            account.SecurityStamp = Guid.NewGuid().ToString();
            Assert.True((await users.UpdateAsync(account)).Succeeded);
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = Bearer(tokens);
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [PostgresFact]
    public async Task PlatformUserUsesSameSubjectInPublicAppWithoutPlatformPermissions()
    {
        await using var fixture = await CreateAsync();
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();

        var publicRequest = AuthorizeUrl(PublicClient);
        using var challenge = await browser.GetAsync(publicRequest);
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        Assert.StartsWith("/account/login?continuation=", challenge.Headers.Location!.OriginalString);
        using var invalidContext = await browser.GetAsync("/account/login?continuation=invalid");
        Assert.Equal(HttpStatusCode.BadRequest, invalidContext.StatusCode);

        var publicTokens = await fixture.IssueAsync(browser, PublicClient, Scopes);
        var publicIdentity = await GetUserInfoAsync(browser, publicTokens);
        Assert.Equal(fixture.UserId, publicIdentity.GetProperty("sub").GetString());
        Assert.Equal("security-admin@example.test", publicIdentity.GetProperty("email").GetString());
        Assert.False(publicIdentity.TryGetProperty("role", out _));
        var publicToken = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(
            publicTokens.GetProperty("id_token").GetString());
        Assert.False(publicToken.TryGetClaim(PandaAuthPublicRegistration.ResultClaim, out _));

        using var platformChallenge = await browser.GetAsync(AuthorizeUrl(PlatformClient));
        Assert.StartsWith("/account/login?", platformChallenge.Headers.Location!.PathAndQuery);
        var platformTokens = await fixture.IssueAsync(browser, PlatformClient, Scopes);
        var platformIdentity = await GetUserInfoAsync(browser, platformTokens);
        Assert.Equal(fixture.UserId, platformIdentity.GetProperty("sub").GetString());
        Assert.Equal(PandaAuthRoles.Admin, Assert.Single(platformIdentity.GetProperty("role").EnumerateArray()).GetString());
    }

    [PostgresFact]
    public async Task PlatformGrantAndRevocationLeaveThePublicSessionAndIdentityIntact()
    {
        await using var fixture = await CreateAsync();
        string targetId;
        const string targetName = "unified-member";
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            var target = new PandaUser
            {
                UserName = targetName, Email = "unified-member@example.test",
                EmailConfirmed = true, Audience = AccountAudience.Public,
            };
            Assert.True((await users.CreateAsync(target, fixture.AdminPassword)).Succeeded);
            targetId = target.Id;
        }

        using var publicBrowser = fixture.Browser();
        using var platformBrowser = fixture.Browser();
        using var adminBrowser = fixture.Browser();
        var publicTokens = await fixture.IssueAsync(publicBrowser, PublicClient, Scopes, userName: targetName);
        await AssertPlatformCookieMissingAsync(publicBrowser);

        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        var admin = await fixture.IssueAsync(adminBrowser, PandaAuthAdminApi.ClientId, Scopes + " " + PandaAuthAdminApi.Scope);
        var path = PandaAuthAdminApi.UserPlatformAccess(targetId);
        using (var noGrant = await SetPlatformAccessAsync(true))
        {
            Assert.Equal(HttpStatusCode.Forbidden, noGrant.StatusCode);
            Assert.True(noGrant.Headers.Contains(MfaOperationGrantGate.GrantRequiredHeader));
        }

        await ChangeAsync(true);
        var platformTokens = await fixture.IssueAsync(platformBrowser, PlatformClient, Scopes, userName: targetName);
        Assert.Equal(targetId, (await GetUserInfoAsync(platformBrowser, platformTokens)).GetProperty("sub").GetString());

        await ChangeAsync(false);
        await AssertPlatformCookieMissingAsync(platformBrowser);
        using (var invalid = await RefreshAsync(platformBrowser, PlatformClient, platformTokens))
            Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(targetId, (await GetUserInfoAsync(publicBrowser, publicTokens)).GetProperty("sub").GetString());
        using (var refreshed = await RefreshAsync(publicBrowser, PublicClient, publicTokens))
            Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);

        await ChangeAsync(true);
        using var stillInvalid = await RefreshAsync(platformBrowser, PlatformClient, platformTokens);
        Assert.Equal(HttpStatusCode.BadRequest, stillInvalid.StatusCode);

        async Task ChangeAsync(bool enabled)
        {
            await using (var db = fixture.Context())
            {
                var factor = await db.TotpFactors.SingleAsync(row => row.UserId == fixture.UserId);
                // The test makes multiple operations within a single TOTP timestep.
                factor.LastAcceptedTimeStep = null;
                await db.SaveChangesAsync();
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, "/admin-api/mfa-grants");
            request.Headers.Authorization = Bearer(admin);
            request.Content = JsonContent.Create(new
            {
                operation = MfaOperations.AdminSetPlatformAccess, targetId,
                parameters = new { enabled = enabled ? "true" : "false" },
                totpCode = fixture.CurrentTotpCode(),
                currentPassword = fixture.AdminPassword,
            });
            using var issued = await adminBrowser.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, issued.StatusCode);
            var grant = (await issued.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("grantId").GetGuid();
            using var changed = await SetPlatformAccessAsync(enabled, grant);
            Assert.Equal(HttpStatusCode.OK, changed.StatusCode);
        }

        async Task<HttpResponseMessage> SetPlatformAccessAsync(bool enabled, Guid? grant = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, path);
            request.Headers.Authorization = Bearer(admin);
            if (grant is { } id) request.Headers.Add(MfaOperationGrantGate.GrantHeader, id.ToString());
            request.Content = JsonContent.Create(new { enabled });
            return await adminBrowser.SendAsync(request);
        }
    }

    private static async Task<SecurityProtocolFixture> CreateAsync(string? currentEmailConsumer = null)
    {
        var settings = new Dictionary<string, string> { [AccountAdmission.UnifiedConfigurationKey] = "true" };
        if (currentEmailConsumer is not null)
            settings["Profile:CurrentVerifiedEmailClients"] = currentEmailConsumer;
        var fixture = await SecurityProtocolFixture.CreateAsync(settings: settings);
        try
        {
            await fixture.RegisterClientAsync(PublicClient, publicClient: true);
            await fixture.RegisterClientAsync(PlatformClient);
            return fixture;
        }
        catch
        {
            await fixture.DisposeAsync();
            throw;
        }
    }

    internal static string AuthorizeUrl(string client) =>
        "/connect/authorize?client_id=" + client +
        "&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback&response_type=code&scope=openid" +
        "&state=unified-state&nonce=unified-nonce&code_challenge_method=S256&code_challenge=" + new string('a', 43);

    private static async Task AssertPlatformCookieMissingAsync(HttpClient browser)
    {
        using var response = await browser.GetAsync(AuthorizeUrl(PlatformClient) + "&prompt=none");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("error=login_required", response.Headers.Location!.OriginalString);
    }

    private static AuthenticationHeaderValue Bearer(JsonElement tokens) =>
        new("Bearer", tokens.GetProperty("access_token").GetString());

    internal static async Task<JsonElement> GetUserInfoAsync(HttpClient browser, JsonElement tokens)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = Bearer(tokens);
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    internal static async Task<HttpResponseMessage> RefreshAsync(HttpClient browser, string client, JsonElement tokens)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = client,
            ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
        });
        return await browser.PostAsync("/connect/token", form);
    }
}
