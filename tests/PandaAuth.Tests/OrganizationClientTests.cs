using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class OrganizationClientTests
{
    [Theory]
    [InlineData(AccountAudience.Public)]
    [InlineData(AccountAudience.Platform)]
    public async Task Shared_login_preserves_the_same_session_through_exchange_and_revokes_it_only(AccountAudience audience)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true"
        }).Build();
        using var provider = TestUserStoreHost.Create(configuration: config);
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = audience, UserName = "member", Email = "member@example.test", EmailConfirmed = true };
        Assert.True((await users.CreateAsync(user)).Succeeded);
        await provider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(
            OrganizationClient.Descriptor(new string('x', 48)));

        string cookie;
        using (var scope = provider.CreateScope())
        {
            var login = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            login.Request.Scheme = "https";
            login.Request.Host = new HostString("localhost");
            await scope.ServiceProvider.GetRequiredService<LoginSessionService>()
                .SignInWithMfaAsync(login, user, MfaClaimTypes.Totp, emailLogin: true);
            cookie = login.Response.Headers.SetCookie.Single()!.Split(';')[0];
        }
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var context = controller.HttpContext;
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("localhost");
        context.Request.Headers.Cookie = cookie;
        context.Features.Set(new OpenIddictServerAspNetCoreFeature
        {
            Transaction = new OpenIddictServerTransaction { Request = new OpenIddictRequest
            {
                ClientId = OrganizationClient.Id, ResponseType = ResponseTypes.Code,
                RedirectUri = OrganizationClient.Callback, State = "state", Nonce = "nonce",
                CodeChallengeMethod = CodeChallengeMethods.Sha256, CodeChallenge = new string('x', 43),
                Scope = "openid profile"
            } }
        });
        var code = Assert.IsType<SignInResult>(await controller.Authorize()).Principal!;
        Assert.True(OrganizationClient.HasPublicIdentity(code));
        Assert.True(AccountEmailLogin.Satisfied(config, OrganizationClient.Id, code, user));
        var sid = Assert.Single(code.FindAll(PandaAuthClaims.SsoSessionId)).Value;
        var access = await controller.CreatePrincipalAsync(user, code.GetScopes(), code, Claims.AuthenticationTime,
            AccountAudience.Public, client: OrganizationClient.Id);
        access.SetPresenters([OrganizationClient.Id]);
        Assert.True(OrganizationClient.HasPublicIdentity(access));
        Assert.Equal(sid, Assert.Single(access.FindAll(PandaAuthClaims.SsoSessionId)).Value);
        Assert.Empty(access.FindAll(Claims.Email));
        Assert.Empty(access.FindAll(Claims.Role));
        foreach (var name in new[] { MfaClaimTypes.Method, MfaClaimTypes.VerifiedAt })
        {
            var claim = Assert.Single(access.FindAll(name));
            Assert.Equal(Assert.Single(code.FindAll(name)).Value, claim.Value);
            Assert.Contains(Destinations.IdentityToken, claim.GetDestinations());
            Assert.Contains(Destinations.AccessToken, claim.GetDestinations());
        }
        var revocations = provider.GetRequiredService<SessionRevocationService>();
        var guard = new RejectRevokedSsoSession(revocations, users, config, provider);
        async Task Check(ClaimsPrincipal ticket, bool authorizationCode, bool denied)
        {
            var authentication = new OpenIddictServerEvents.ProcessAuthenticationContext(new OpenIddictServerTransaction
            {
                Request = new OpenIddictRequest { ClientId = OrganizationClient.Id,
                    GrantType = authorizationCode ? GrantTypes.AuthorizationCode : null }
            });
            if (authorizationCode) authentication.AuthorizationCodePrincipal = ticket;
            else authentication.AccessTokenPrincipal = ticket;
            await guard.HandleAsync(authentication);
            Assert.Equal(denied, authentication.IsRejected);
            if (denied) Assert.Equal(authorizationCode ? Errors.InvalidGrant : Errors.InvalidToken, authentication.Error);
        }
        await Check(code, true, false);
        await Check(access, false, false);
        var other = await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user, emailLogin: true);
        var second = await controller.CreatePrincipalAsync(user, code.GetScopes(), other,
            audience: AccountAudience.Public, client: OrganizationClient.Id);
        second.SetPresenters([OrganizationClient.Id]);
        Assert.NotEqual(sid, Assert.Single(second.FindAll(PandaAuthClaims.SsoSessionId)).Value);
        await revocations.RevokeAsync(PandaAuthSessionApi.SsoPartition, sid, default);
        await Check(code, true, true);
        await Check(access, false, true);
        await Check(second, false, false);
    }

    [Fact]
    public void Descriptor_is_a_confidential_public_identity_without_registration_or_refresh()
    {
        var app = OrganizationClient.Descriptor(new string('x', 48));
        Assert.Equal("panda-account-organization-web", app.ClientId);
        Assert.Equal(ClientTypes.Confidential, app.ClientType);
        Assert.Equal("public", app.Properties[AccountAdmission.AudienceProperty].GetString());
        Assert.False(app.Properties[AccountAdmission.RegistrationProperty].GetBoolean());
        Assert.Equal("https://account.pandacloud.cc/org/callback/pandaauth", Assert.Single(app.RedirectUris).AbsoluteUri);
        Assert.Equal("https://account.pandacloud.cc/org/callback/logout/pandaauth", Assert.Single(app.PostLogoutRedirectUris).AbsoluteUri);
        Assert.Equal(Requirements.Features.ProofKeyForCodeExchange, Assert.Single(app.Requirements));
        Assert.True(app.Permissions.SetEquals([Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode,
            Permissions.ResponseTypes.Code, Permissions.Scopes.Profile]));
        Assert.True(AccountEmailLogin.Required(null, app.ClientId));
    }

    [Theory]
    [InlineData("Kind", "product")]
    [InlineData("RedirectUri", "https://account.pandacloud.cc/ORG/callback/pandaauth")]
    [InlineData("Kind", "account-center")]
    [InlineData("ClientId", "panda-account-web")]
    [InlineData("ClientId", "panda-account-organization-isolated")]
    [InlineData("AllowAccountCenterRegistration", "true")]
    [InlineData("SessionStateClientSecret", "invalid")]
    [InlineData("RedirectUri", "https://account.pandacloud.cc/me/callback/login/pandaauth")]
    [InlineData("RedirectUri", "https://account.pandacloud.cc/org/x/../callback/pandaauth")]
    [InlineData("PostLogoutRedirectUri", "https://account.pandacloud.cc/org/callback/logout/pandaauth?next=/")]
    [InlineData("PostLogoutRedirectUri", "https://account.pandacloud.cc/org/")]
    public async Task Rejects_aliases_before_database_access(string field, string value)
    {
        var config = new ConfigurationManager();
        config["Auth:Issuer"] = "https://auth.pandacloud.cc/";
        var section = config.GetSection("Auth:PublicWebClientRegistration");
        section["Enabled"] = "true";
        section["Kind"] = OrganizationClient.Kind;
        section["ClientId"] = OrganizationClient.Id;
        section["ClientSecret"] = new string('x', 48);
        section["RedirectUri"] = OrganizationClient.Callback;
        section["PostLogoutRedirectUri"] = OrganizationClient.Logout;
        section[field] = value;
        var env = new HostApplicationBuilder(new HostApplicationBuilderSettings
            { EnvironmentName = Environments.Production, DisableDefaults = true }).Environment;
        using var output = new StringWriter();
        Assert.Equal(2, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], config, env, output));
        Assert.Contains("public_client_registration_input_invalid", output.ToString());
        Assert.DoesNotContain(new string('x', 48), output.ToString());
    }

    [Theory]
    [InlineData("https://account.pandacloud.cc/org/callback/pandaauth", "https://account.pandacloud.cc/product/finish")]
    [InlineData("https://account.pandacloud.cc/product/signin", "https://account.pandacloud.cc/org/callback/logout/pandaauth")]
    [InlineData("https://account.pandacloud.cc/ORG/callback/pandaauth/", "https://account.pandacloud.cc/product/finish")]
    [InlineData("https://account.pandacloud.cc/product/signin", "https://account.pandacloud.cc/org%2Fcallback/logout/pandaauth")]
    public async Task Other_clients_cannot_occupy_organization_callbacks(string login, string logout)
    {
        var config = new ConfigurationManager();
        config["Auth:Issuer"] = "https://auth.pandacloud.cc/";
        var section = config.GetSection("Auth:PublicWebClientRegistration");
        section["Enabled"] = "true";
        section["Kind"] = "product";
        section["ClientId"] = "test-product-client";
        section["ClientSecret"] = new string('x', 48);
        section["RedirectUri"] = login;
        section["PostLogoutRedirectUri"] = logout;
        var env = new HostApplicationBuilder(new HostApplicationBuilderSettings
            { EnvironmentName = Environments.Production, DisableDefaults = true }).Environment;
        using var output = new StringWriter();
        Assert.Equal(2, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], config, env, output));
        Assert.Contains("public_client_registration_input_invalid", output.ToString());
        Assert.False(OrganizationClient.OwnsCallback(new Uri("https://product.example.test/org/callback/pandaauth")));
        Assert.False(OrganizationClient.OwnsCallback(new Uri("https://account.pandacloud.cc/me/callback/login/pandaauth")));
    }

    [Theory]
    [InlineData("openid profile", true)]
    [InlineData("profile openid", true)]
    [InlineData("openid", false)]
    [InlineData("openid profile offline_access", false)]
    [InlineData("openid profile roles", false)]
    [InlineData("openid profile email", false)]
    public void Requires_shared_public_login_and_exact_authorization_request(string scope, bool allowed)
    {
        var request = new OpenIddictRequest
        {
            ClientId = OrganizationClient.Id, ResponseType = ResponseTypes.Code,
            RedirectUri = OrganizationClient.Callback, State = "state", Nonce = "nonce",
            CodeChallengeMethod = CodeChallengeMethods.Sha256, CodeChallenge = new string('x', 43), Scope = scope,
        };
        bool Valid() => OrganizationClient.Allows(request, AccountAudience.Public, true, false);
        Assert.Equal(allowed, Valid());
        Assert.False(OrganizationClient.Allows(request, AccountAudience.Platform, true, false));
        Assert.False(OrganizationClient.Allows(request, AccountAudience.Public, false, false));
        Assert.False(OrganizationClient.Allows(request, AccountAudience.Public, true, true));
        request.CodeChallengeMethod = "plain";
        Assert.False(Valid());
        request.CodeChallengeMethod = CodeChallengeMethods.Sha256;
        request.RedirectUri += "/";
        Assert.False(Valid());
    }
}
