using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class OrganizationClientTests
{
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
