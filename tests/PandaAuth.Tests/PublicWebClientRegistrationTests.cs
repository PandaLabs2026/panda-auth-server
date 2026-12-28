using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class PublicWebClientRegistrationTests
{
    [PostgresTheory]
    [InlineData("bamboo-web", "product", "https://bamboo.pandacloud.cc/callback/pandaauth", "https://bamboo.pandacloud.cc/callback/logout/pandaauth")]
    [InlineData("oasis-shared-web", "invitation-only-product", "https://oasis.pandacloud.cc/signin-oidc", "https://oasis.pandacloud.cc/")]
    public async Task Product_language_only_changes_one_permission_on_an_exact_existing_client(
        string clientId, string kind, string login, string logout)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        const string section = "Auth:PublicWebClientRegistration:";
        const string change = "--set-public-product-language-only";
        const string secret = "synthetic-language-test-client-secret";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true", [section + "Kind"] = kind,
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = clientId, [section + "ClientSecret"] = secret,
            [section + "RedirectUri"] = login, [section + "PostLogoutRedirectUri"] = logout,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        Task<int> Run(string operation = change) => PublicWebClientRegistrationCommand.RunAsync(
            [operation], configuration, environment, output);
        async Task<string[]> PermissionsAsync()
        {
            await using var scope = fixture.Host.Services.CreateAsyncScope();
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var client = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(clientId));
            Assert.True(await applications.ValidateClientSecretAsync(client, secret));
            Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(client)));
            Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(client)));
            return (await applications.GetPermissionsAsync(client)).Order(StringComparer.Ordinal).ToArray();
        }

        Assert.True(PublicWebClientRegistrationCommand.IsRequested([change]));
        configuration[section + "AllowAccountLanguage"] = "true";
        Assert.Equal(2, await Run());
        configuration[section + "AllowAccountLanguage"] = null;
        Assert.Equal(0, await Run(PublicWebClientRegistrationCommand.Argument));
        var original = await PermissionsAsync();
        const string permission = Permissions.Prefixes.Scope + "locale";
        Assert.DoesNotContain(permission, original);
        Assert.Equal(2, await Run());
        configuration[section + "AllowAccountLanguage"] = "invalid";
        Assert.Equal(2, await Run());
        configuration[section + "AllowAccountLanguage"] = "true";
        configuration[section + "ClientSecret"] = secret + "-different";
        Assert.Equal(2, await Run());
        configuration[section + "ClientSecret"] = secret;
        configuration[section + "RedirectUri"] = login + "/other";
        Assert.Equal(2, await Run());
        configuration[section + "RedirectUri"] = login;
        configuration[section + "ClientId"] = "oasis-web";
        Assert.Equal(2, await Run());
        configuration[section + "ClientId"] = clientId;
        Assert.Equal(original, await PermissionsAsync());

        Assert.Equal(0, await Run());
        Assert.Equal(0, await Run());
        Assert.Equal(original.Append(permission).Order(StringComparer.Ordinal), await PermissionsAsync());
        configuration[section + "AllowAccountLanguage"] = "false";
        Assert.Equal(0, await Run());
        Assert.Equal(0, await Run());
        Assert.Equal(original, await PermissionsAsync());
        configuration[section + "AllowAccountLanguage"] = null;
        Assert.Equal(0, await Run(PublicWebClientRegistrationCommand.Argument));
        Assert.DoesNotContain(secret, output.ToString());

        // A conflicting resource could otherwise turn language selection into an API grant.
        await using var other = fixture.Host.Services.CreateAsyncScope();
        var scopes = other.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var locale = Assert.IsAssignableFrom<object>(await scopes.FindByNameAsync("locale"));
        Assert.Empty(await scopes.GetResourcesAsync(locale));
        var conflict = new OpenIddictScopeDescriptor();
        await scopes.PopulateAsync(conflict, locale);
        conflict.Resources.Add("unrelated-api");
        await scopes.UpdateAsync(locale, conflict);
        configuration[section + "AllowAccountLanguage"] = "true";
        Assert.Equal(2, await Run());
        Assert.Equal(original, await PermissionsAsync());
    }

    [PostgresFact]
    public async Task RegistersInvitationOnlyClientForPublicLoginAndRefresh()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string clientId = "fixture-invited-public-product";
        const string login = "https://product.example.test/signin-oidc";
        const string logout = "https://product.example.test/";
        const string secret = "synthetic-invited-public-product-client-secret";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = "invitation-only-product",
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = clientId,
            [section + "ClientSecret"] = secret,
            [section + "RedirectUri"] = login,
            [section + "PostLogoutRedirectUri"] = logout,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Production, DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        Task<int> Run() => PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], configuration, environment, output);

        configuration[section + "ClientId"] = "oasis-shared-ops-web";
        Assert.Equal(2, await Run());
        configuration[section + "ClientId"] = clientId;
        configuration[section + "RedirectUri"] = "https://product.example.test/";
        Assert.Equal(2, await Run());
        configuration[section + "RedirectUri"] = login;
        configuration[section + "PostLogoutRedirectUri"] = "https://other.example.test/";
        Assert.Equal(2, await Run());
        configuration[section + "PostLogoutRedirectUri"] = logout;
        Assert.True(await Run() == 0, output.ToString());
        Assert.Equal(0, await Run());
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var client = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(clientId));
        Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(client)));
        Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(client)));
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, await applications.GetRequirementsAsync(client));
        var permissions = await applications.GetPermissionsAsync(client);
        Assert.Contains(Permissions.GrantTypes.RefreshToken, permissions);
        Assert.Contains(Permissions.Scopes.Profile, permissions);
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, permissions);
        var admission = new AccountAdmission(applications);
        Assert.Equal(PandaAuth.Server.Domain.AccountAudience.Public, await admission.ResolveAsync(clientId, default));
        Assert.False(await admission.AllowsRegistrationAsync(clientId, default));

        configuration[section + "Kind"] = "product";
        configuration[section + "PostLogoutRedirectUri"] = "https://product.example.test/signed-out";
        Assert.Equal(2, await Run());
        Assert.False(await admission.AllowsRegistrationAsync(clientId, default));
        Assert.DoesNotContain(secret, output.ToString());
    }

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
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    public async Task RegistersOnlyExactPublicClientAndRefusesConflictingRerun(bool accountCenter, bool accountSignup,
        bool standalone)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string secret = "synthetic-public-web-client-registration-secret";
        var id = standalone ? "panda-account-web" : accountCenter ? "fixture-public-me" : "fixture-public-product";
        var login = standalone ? "https://account.pandacloud.cc/me/callback/login/pandaauth" : accountCenter
            ? "https://auth.pandacloud.cc/public/me/callback/login/pandaauth" : "https://product.example.test/callback/pandaauth";
        var logout = standalone ? "https://account.pandacloud.cc/me/callback/logout/pandaauth" : accountCenter
            ? "https://auth.pandacloud.cc/public/me/callback/logout/pandaauth" : "https://product.example.test/callback/logout/pandaauth";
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
            var sessionId = standalone ? PublicWebClientRegistrationCommand.AccountSessionClient : PandaAuthSessionApi.PublicMeClientId;
            var session = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(sessionId));
            Assert.True(await applications.ValidateClientSecretAsync(session, secret + "-session"));
            Assert.Contains(Permissions.Prefixes.Scope + PandaAuthSessionApi.Scope, await applications.GetPermissionsAsync(session));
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
    public async Task RegistersOrganizationForExistingSharedAccountsOnly()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string clientId = "panda-account-organization-web";
        const string issuer = "https://auth.pandacloud.cc/";
        const string accountOrigin = "https://account.pandacloud.cc/";
        const string login = accountOrigin + "org/callback/pandaauth";
        const string logout = accountOrigin + "org/callback/logout/pandaauth";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = issuer,
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = "account-organization",
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            [section + "ClientId"] = clientId,
            [section + "ClientSecret"] = "synthetic-account-organization-client-secret",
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
        configuration[section + "AllowAccountCenterRegistration"] = null;
        configuration[section + "Kind"] = "product";
        Assert.Equal(2, await Run());
        configuration[section + "Kind"] = "account-organization";
        configuration[section + "RedirectUri"] = issuer + "org/callback/pandaauth";
        configuration[section + "PostLogoutRedirectUri"] = issuer + "org/callback/logout/pandaauth";
        Assert.Equal(2, await Run());
        configuration[section + "RedirectUri"] = login;
        configuration[section + "PostLogoutRedirectUri"] = logout;
        Assert.Equal(0, await Run());

        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = Assert.IsAssignableFrom<object>(await applications.FindByClientIdAsync(clientId));
        Assert.Equal(login, Assert.Single(await applications.GetRedirectUrisAsync(app)));
        Assert.Equal(logout, Assert.Single(await applications.GetPostLogoutRedirectUrisAsync(app)));
        var properties = await applications.GetPropertiesAsync(app);
        Assert.Equal("public", properties[AccountAdmission.AudienceProperty].GetString());
        Assert.False(properties[AccountAdmission.RegistrationProperty].GetBoolean());
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, await applications.GetRequirementsAsync(app));
        Assert.True(OrganizationClient.Descriptor("fixture").Permissions.SetEquals(await applications.GetPermissionsAsync(app)));
        Assert.Equal(0, await Run());
        configuration[section + "ClientSecret"] = new string('y', 48);
        Assert.Equal(2, await Run());
    }

    [PostgresFact]
    public async Task RegistersDedicatedAccountAdminForPlatformLoginOnly()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        const string section = "Auth:PublicWebClientRegistration:";
        const string clientId = "panda-account-admin-web";
        const string issuer = "https://auth.pandacloud.cc/";
        const string accountOrigin = "https://account.pandacloud.cc/";
        const string login = accountOrigin + "admin/callback/pandaauth";
        const string logout = accountOrigin + "admin/callback/logout/pandaauth";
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
        configuration[section + "RedirectUri"] = issuer + "admin/callback/pandaauth";
        configuration[section + "PostLogoutRedirectUri"] = issuer + "admin/callback/logout/pandaauth";
        Assert.Equal(2, await Run());
        configuration[section + "RedirectUri"] = login;
        configuration[section + "PostLogoutRedirectUri"] = logout;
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
