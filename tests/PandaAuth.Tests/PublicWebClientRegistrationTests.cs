using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class PublicWebClientRegistrationTests
{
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
    public async Task CanonicalAccountCenterCallbacksPreserveAndRestoreTheExistingClient()
    {
        await using var fixture = await RegistrationDatabase.CreateAsync();
        await using var scope = fixture.Provider.CreateAsyncScope();
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { ProfileScopes.Resource } });
        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaAuthSessionApi.Scope, Resources = { PandaAuthSessionApi.Audience },
        });
        const string id = "panda-account-web";
        const string section = "Auth:PublicWebClientRegistration:";
        const string oldOrigin = "https://account.pandacloud.cc";
        const string newOrigin = "https://account.pandalabs.cc";
        const string login = "/me/callback/login/pandaauth";
        const string logout = "/me/callback/logout/pandaauth";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["ConnectionStrings:Migration"] = fixture.Connection,
            [section + "Enabled"] = "true",
            [section + "Kind"] = "account-center",
            [section + "AllowAccountCenterRegistration"] = "false",
            [section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.Connection).Database,
            [section + "ClientId"] = id,
            [section + "ClientSecret"] = "synthetic-canonical-account-registration-secret",
            [section + "SessionStateClientSecret"] = "synthetic-canonical-session-registration-secret",
            [section + "RedirectUri"] = oldOrigin + login,
            [section + "PostLogoutRedirectUri"] = oldOrigin + logout,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development,
            DisableDefaults = true,
        }).Environment;

        Task<int> Run(string argument) => PublicWebClientRegistrationCommand.RunAsync(
            [argument], configuration, environment, TextWriter.Null);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuth.Server.Infrastructure.Persistence.PandaAuthDbContext>();
        Task<OpenIddictEntityFrameworkCoreApplication> ReadClient() =>
            db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().SingleAsync(client => client.ClientId == id);

        var callbacks = PublicWebClientRegistrationCommand.SetAccountCenterCallbacksArgument;
        configuration[section + "EnableCanonicalCallbacks"] = "true";
        Assert.Equal(2, await Run(callbacks));
        Assert.Equal(0, await Run(PublicWebClientRegistrationCommand.Argument));
        var original = await ReadClient();
        Assert.Equal(0, await Run(callbacks));
        Assert.Equal(0, await Run(callbacks));
        Assert.Equal(0, await Run(PublicWebClientRegistrationCommand.Argument));
        var enabled = await ReadClient();
        Assert.Contains(oldOrigin + login, enabled.RedirectUris);
        Assert.Contains(oldOrigin + logout, enabled.PostLogoutRedirectUris);
        Assert.Contains(newOrigin + login, enabled.RedirectUris);
        Assert.Contains(newOrigin + logout, enabled.PostLogoutRedirectUris);
        Assert.Equal(original.Properties, enabled.Properties);
        Assert.Equal(original.Permissions, enabled.Permissions);
        Assert.Equal(original.ClientSecret, enabled.ClientSecret);

        configuration[section + "EnableCanonicalCallbacks"] = "false";
        Assert.Equal(0, await Run(callbacks));
        Assert.Equal(0, await Run(callbacks));
        var restored = await ReadClient();
        Assert.Equal(original.RedirectUris, restored.RedirectUris);
        Assert.Equal(original.PostLogoutRedirectUris, restored.PostLogoutRedirectUris);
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
