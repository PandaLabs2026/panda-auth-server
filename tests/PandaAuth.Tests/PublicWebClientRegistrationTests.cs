using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class PublicWebClientRegistrationTests
{
    [PostgresFact]
    public async Task RegistersDriveWithLoopbackPortFlexibilityAndSeparateIntrospection()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicDriveClientRegistration:";
        const string secret = "synthetic-drive-introspection-registration-secret";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "IntrospectionSecret"] = secret,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        Task<int> Run() => PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.DriveArgument], configuration, environment, output);

        Assert.Equal(0, await Run());
        Assert.Equal(0, await Run());
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var desktop = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync("panda-drive-desktop"));
        Assert.True(await applications.ValidateRedirectUriAsync(desktop, "http://127.0.0.1:47651/drive/callback"));
        Assert.False(await applications.ValidateRedirectUriAsync(desktop, "http://localhost:47651/drive/callback"));
        Assert.False(await applications.ValidateRedirectUriAsync(desktop, "http://127.0.0.1:47651/other"));
        var properties = await applications.GetPropertiesAsync(desktop);
        Assert.Equal("public", properties[AccountAdmission.AudienceProperty].GetString());
        Assert.False(properties[AccountAdmission.RegistrationProperty].GetBoolean());
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var permission = Assert.IsAssignableFrom<object>(await scopes.FindByNameAsync("drive.team.sync"));
        Assert.Equal(new[] { "panda-drive", "panda-drive-introspection" },
            (await scopes.GetResourcesAsync(permission)).Order(StringComparer.Ordinal));
        var introspector = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync("panda-drive-introspection"));
        Assert.Equal(Permissions.Endpoints.Introspection, Assert.Single(await applications.GetPermissionsAsync(introspector)));
        Assert.True(await applications.ValidateClientSecretAsync(introspector, secret));

        configuration[section + "IntrospectionSecret"] = secret + "-conflict";
        Assert.Equal(2, await Run());
        Assert.DoesNotContain(secret, output.ToString());
    }

    [PostgresTheory]
    [InlineData("product-login", "https://product.example.test/", 0)]
    [InlineData("product-login", "https://another.example.test/", 2)]
    [InlineData("product", "https://product.example.test/", 2)]
    public async Task RegistersInvitationOnlyBrowserClientsWithRefreshAndExactLogout(
        string kind, string logout, int result)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            [PublicRegistrationController.EnabledConfiguration] = "true",
        });
        const string section = "Auth:PublicWebClientRegistration:";
        const string clientId = "fixture-invitation-web";
        const string login = "https://product.example.test/signin-oidc";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = kind,
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = clientId,
            [section + "ClientSecret"] = SecurityProtocolFixture.Secret,
            [section + "RedirectUri"] = login,
            [section + "PostLogoutRedirectUri"] = logout,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        Task<int> Run() => PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], configuration, environment, TextWriter.Null);

        Assert.Equal(result, await Run());
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var client = await applications.FindByClientIdAsync(clientId);
        if (result != 0)
        {
            Assert.Null(client);
            return;
        }

        Assert.Equal(0, await Run());
        Assert.NotNull(client);
        Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(client)));
        Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(client)));
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, await applications.GetRequirementsAsync(client));
        var properties = await applications.GetPropertiesAsync(client);
        Assert.Equal("public", properties[AccountAdmission.AudienceProperty].GetString());
        Assert.False(properties[AccountAdmission.RegistrationProperty].GetBoolean());
        var permissions = await applications.GetPermissionsAsync(client);
        Assert.Contains(Permissions.GrantTypes.RefreshToken, permissions);
        Assert.Contains(Permissions.Scopes.Profile, permissions);
        Assert.Contains(Permissions.Endpoints.Revocation, permissions);
        Assert.Contains(Permissions.Prefixes.Scope + Scopes.OfflineAccess, permissions);
        Assert.DoesNotContain(Permissions.Scopes.Roles, permissions);
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, permissions);

        var user = new PandaUser
        {
            UserName = "existing-public-account", Email = "existing-public@example.test",
            Audience = AccountAudience.Public, EmailConfirmed = true,
        };
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        Assert.True((await users.CreateAsync(user, fixture.AdminPassword)).Succeeded);

        using var browser = fixture.Browser();
        const string requestedScopes = "openid profile email offline_access";
        var tokens = await fixture.IssueAsync(browser, clientId, requestedScopes,
            callbackUri: new Uri(login), userName: user.UserName);
        using var userInfo = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        userInfo.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        using var infoResponse = await browser.SendAsync(userInfo);
        infoResponse.EnsureSuccessStatusCode();
        var info = await infoResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(user.Id, info.GetProperty("sub").GetString());
        Assert.Equal(user.Email, info.GetProperty("email").GetString());
        var identity = new JsonWebToken(tokens.GetProperty("id_token").GetString());
        Assert.True(identity.GetPayloadValue<bool>(Claims.EmailVerified));

        using var refresh = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId, ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = GrantTypes.RefreshToken, ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
        });
        using var refreshed = await browser.PostAsync("/connect/token", refresh);
        refreshed.EnsureSuccessStatusCode();

        using var freshBrowser = fixture.Browser();
        var registration = QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = clientId, ["redirect_uri"] = login, ["response_type"] = "code",
            ["scope"] = requestedScopes, ["state"] = "invitation-state", ["nonce"] = "invitation-nonce",
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(new string('a', 43)))),
            [PandaAuthPublicRegistration.IntentParameter] = PandaAuthPublicRegistration.IntentValue,
        });
        using var denied = await freshBrowser.GetAsync(registration);
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.Equal(Errors.InvalidRequest, QueryHelpers.ParseQuery(denied.Headers.Location!.Query)["error"].ToString());
    }

    [PostgresTheory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task RegistersOnlyExactPublicClientAndRefusesConflictingRerun(bool accountCenter, bool accountSignup)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string secret = "synthetic-public-web-client-registration-secret";
        var id = accountCenter ? "fixture-public-me" : "fixture-public-product";
        var login = accountCenter ? "https://auth.pandacloud.cc/public/me/callback/login/pandaauth"
            : "https://product.example.test/callback/pandaauth";
        var logout = accountCenter ? "https://auth.pandacloud.cc/public/me/callback/logout/pandaauth"
            : "https://product.example.test/callback/logout/pandaauth";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = accountCenter ? "account-center" : "product",
            [section + "AllowAccountCenterRegistration"] = accountSignup.ToString(),
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = id,
            [section + "ClientSecret"] = secret,
            [section + "SessionStateClientSecret"] = secret + "-session",
            [section + "RedirectUri"] = login,
            [section + "PostLogoutRedirectUri"] = logout,
        }).Build();

        if (accountCenter)
        {
            var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
                await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { ProfileScopes.Resource } });
            await scopes.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = PandaAuthSessionApi.Scope, Resources = { PandaAuthSessionApi.Audience },
            });
        }

        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = accountSignup ? Environments.Production : Environments.Development, DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        Task<int> Run() => PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], configuration, environment, output);

        Assert.Equal(0, await Run());
        Assert.Equal(0, await Run());
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(id));
        Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(app)));
        Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(app)));
        var properties = await applications.GetPropertiesAsync(app);
        Assert.Equal("public", properties[AccountAdmission.AudienceProperty].GetString());
        Assert.Equal(!accountCenter || accountSignup, properties[AccountAdmission.RegistrationProperty].GetBoolean());
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, await applications.GetPermissionsAsync(app));

        if (accountCenter)
        {
            Task<int> SetEligibility() => PublicWebClientRegistrationCommand.RunAsync(
                ["--set-account-center-registration-only"], configuration, environment, output);
            configuration[section + "AllowAccountCenterRegistration"] = (!accountSignup).ToString();
            Assert.Equal(2, await Run());
            configuration[section + "ClientId"] = id + "-missing";
            Assert.Equal(2, await SetEligibility());
            Assert.Null(await applications.FindByClientIdAsync(id + "-missing"));
            configuration[section + "ClientId"] = id;
            configuration[section + "SessionStateClientSecret"] = secret + "-wrong-session";
            Assert.Equal(2, await SetEligibility());
            configuration[section + "SessionStateClientSecret"] = secret + "-session";
            Assert.Equal(0, await SetEligibility());
            Assert.Equal(0, await SetEligibility());
            configuration[section + "ClientSecret"] = secret + "-wrong-client";
            Assert.Equal(2, await SetEligibility());
            configuration[section + "ClientSecret"] = secret;
            Assert.Equal(0, await Run());
        }
        configuration[section + "ClientSecret"] = secret + "-conflict";
        Assert.Equal(2, await Run());
        Assert.True(await applications.ValidateClientSecretAsync(app, secret));
        Assert.DoesNotContain(secret, output.ToString());
    }

    [PostgresFact]
    public async Task RegistersDedicatedAccountAdminForPlatformLoginOnly()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string clientId = "panda-account-admin-web";
        const string issuer = "https://auth.pandacloud.cc/";
        const string login = issuer + "account-admin/callback/pandaauth";
        const string logout = issuer + "account-admin/callback/logout/pandaauth";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = issuer,
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = "account-admin",
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = clientId,
            [section + "ClientSecret"] = "synthetic-account-admin-client-secret",
            [section + "RedirectUri"] = login,
            [section + "PostLogoutRedirectUri"] = logout,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Production, DisableDefaults = true,
        }).Environment;
        Task<int> Run() => PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], configuration, environment, TextWriter.Null);

        configuration[section + "AllowAccountCenterRegistration"] = "true";
        Assert.Equal(2, await Run());
        configuration[section + "AllowAccountCenterRegistration"] = "false";
        configuration[section + "Kind"] = "product";
        Assert.Equal(2, await Run());
        configuration[section + "Kind"] = "account-admin";
        configuration[section + "RedirectUri"] = issuer + "account-admin/other";
        Assert.Equal(2, await Run());
        configuration[section + "RedirectUri"] = login;
        Assert.Equal(0, await Run());

        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(clientId));
        Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(app)));
        Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(app)));
        var properties = await applications.GetPropertiesAsync(app);
        Assert.Equal("platform", properties[AccountAdmission.AudienceProperty].GetString());
        Assert.False(properties[AccountAdmission.RegistrationProperty].GetBoolean());
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, await applications.GetRequirementsAsync(app));
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, await applications.GetPermissionsAsync(app));
    }
}
