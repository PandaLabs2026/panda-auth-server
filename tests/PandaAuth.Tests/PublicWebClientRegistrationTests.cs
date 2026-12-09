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
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            [section + "Enabled"] = "true",
            [section + "Kind"] = accountCenter ? "account-center" : "product",
            [section + "AllowDevelopmentAccountCenterRegistration"] = accountSignup.ToString(),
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
            EnvironmentName = Environments.Development, DisableDefaults = true,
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

        configuration[section + "ClientSecret"] = secret + "-conflict";
        Assert.Equal(2, await Run());
        Assert.True(await applications.ValidateClientSecretAsync(app, secret));
        Assert.DoesNotContain(secret, output.ToString());
    }
}
