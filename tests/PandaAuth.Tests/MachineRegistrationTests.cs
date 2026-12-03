using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class MachineRegistrationTests
{
    private const string Caller = "fixture-machine-caller";
    private const string Resource = "fixture-machine-resource";
    private const string Scope = "fixture.machine.read";
    private const string Secret = "fixture-only-caller-secret-longer-than-32";
    private const string ResourceSecret = "fixture-only-resource-secret-longer-than-32";

    [Fact]
    public async Task Closed_registration_does_not_connect_or_log_configuration()
    {
        using var output = new StringWriter();
        var configuration = Configure("Host=not-a-database;Database=fixture", "fixture", enabled: false);
        Assert.Equal(2, await Run(configuration, output));
        Assert.Contains("machine_registration_closed", output.ToString());
        Assert.DoesNotContain(Secret, output.ToString());
        Assert.DoesNotContain("not-a-database", output.ToString());
    }

    [PostgresFact]
    public async Task Registers_exact_pair_and_scope_and_checks_secrets_on_repeat()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var service = fixture.Services.CreateAsyncScope();
        var db = service.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var configuration = Configure(db.Database.GetConnectionString()!, db.Database.GetDbConnection().Database);
        using var output = new StringWriter();
        Assert.Equal(0, await Run(configuration, output));
        Assert.Equal(0, await Run(configuration, output));
        var applications = service.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = service.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        Assert.Equal(new[] { Resource }, (await scopes.GetResourcesAsync((await scopes.FindByNameAsync(Scope))!)).ToArray());
        var caller = (await applications.FindByClientIdAsync(Caller))!;
        Assert.Equal(new[] { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + Scope }.Order(),
            (await applications.GetPermissionsAsync(caller)).Order());
        var resource = (await applications.FindByClientIdAsync(Resource))!;
        Assert.Equal(Permissions.Endpoints.Introspection, Assert.Single(await applications.GetPermissionsAsync(resource)));
        configuration["Auth:MachineRegistration:CallerSecret"] = ResourceSecret + "-different";
        Assert.Equal(2, await Run(configuration, output));
        Assert.True(await applications.ValidateClientSecretAsync(caller, Secret));
        Assert.DoesNotContain(Secret, output.ToString());
    }

    [PostgresFact]
    public async Task Refuses_to_adopt_an_existing_client_and_rolls_back_new_records()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var service = fixture.Services.CreateAsyncScope();
        var db = service.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var applications = service.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        await applications.CreateAsync(new OpenIddictApplicationDescriptor {
            ClientId = Resource, ClientType = ClientTypes.Confidential, ClientSecret = ResourceSecret,
            Permissions = { Permissions.Endpoints.Introspection },
        });
        using var output = new StringWriter();
        Assert.Equal(2, await Run(Configure(db.Database.GetConnectionString()!, db.Database.GetDbConnection().Database), output));
        Assert.Null(await applications.FindByClientIdAsync(Caller));
        Assert.Null(await service.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>().FindByNameAsync(Scope));
    }

    [PostgresFact]
    public async Task Issues_one_resource_and_introspects_with_the_dedicated_client()
    {
        const string issuer = "https://localhost/";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string> {
            ["Auth:Issuer"] = issuer,
        });
        using var output = new StringWriter();
        var configuration = Configure(fixture.ConnectionString, new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database!);
        configuration["Auth:Issuer"] = issuer;
        configuration["Auth:MachineRegistration:Issuer"] = issuer;
        Assert.Equal(0, await Run(configuration, output));
        using var browser = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(issuer) });
        using var token = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = Caller, ["client_secret"] = Secret, ["grant_type"] = GrantTypes.ClientCredentials,
            ["scope"] = Scope,
        }));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var accessToken = (await token.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
        using var inspect = await browser.PostAsync("/connect/introspect", new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = Resource, ["client_secret"] = ResourceSecret, ["token"] = accessToken,
        }));
        Assert.Equal(HttpStatusCode.OK, inspect.StatusCode);
        var claims = await inspect.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(claims.GetProperty("active").GetBoolean());
        Assert.Equal(Caller, claims.GetProperty("client_id").GetString());
        Assert.Equal("machine", claims.GetProperty("subject_type").GetString());
        Assert.Equal(Scope, claims.GetProperty("scope").GetString());
        var audience = claims.GetProperty("aud");
        Assert.Equal(Resource, audience.ValueKind == JsonValueKind.Array ? Assert.Single(audience.EnumerateArray()).GetString() : audience.GetString());
    }

    private static IConfigurationRoot Configure(string connection, string database, bool enabled = true) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["ConnectionStrings:Migration"] = connection,
            ["Auth:Issuer"] = "https://fixture.invalid/",
            ["Auth:MachineRegistration:Enabled"] = enabled.ToString(),
            ["Auth:MachineRegistration:Issuer"] = "https://fixture.invalid/",
            ["Auth:MachineRegistration:Database"] = database,
            ["Auth:MachineRegistration:CallerId"] = Caller,
            ["Auth:MachineRegistration:CallerSecret"] = Secret,
            ["Auth:MachineRegistration:ResourceId"] = Resource,
            ["Auth:MachineRegistration:ResourceSecret"] = ResourceSecret,
            ["Auth:MachineRegistration:Scope"] = Scope,
        }).Build();

    private static Task<int> Run(IConfiguration configuration, TextWriter output) =>
        MachineRegistrationCommand.RunAsync(["--register-machine-only"], configuration,
            new HostApplicationBuilder(new HostApplicationBuilderSettings {
                EnvironmentName = Environments.Development, DisableDefaults = true,
            }).Environment, output);
}
