using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class PandeskPilotRegistrationTests
{
    private const string Issuer = "https://t0000-auth.pandacloud.cc/";
    private const string ClientId = "pandesk-t0000-registration-test";
    private const string Secret = "synthetic-pandesk-introspection-secret-for-test";
    private const string Argument = "--register-pandesk-t0000-only";

    [Fact]
    public async Task CommandRejectsWrongIssuerAndMixedArgumentsBeforeConnecting()
    {
        var configuration = Settings("not a connection string");
        var environment = new HostingEnvironment { EnvironmentName = Environments.Production };
        using var output = new StringWriter();
        Assert.True(PandeskPilotRegistrationCommand.IsRequested([Argument, "--migrate"]));
        Assert.Equal(2, await PandeskPilotRegistrationCommand.RunAsync([Argument, "--migrate"], configuration, environment, output));
        Assert.Contains("command_invalid", output.ToString());
        configuration["Auth:Issuer"] = "https://t1234-auth.pandacloud.cc/";
        Assert.Equal(2, await PandeskPilotRegistrationCommand.RunAsync([Argument], configuration, environment, output));
        Assert.Contains("pandesk_registration_input_invalid", output.ToString());
        Assert.DoesNotContain(Secret, output.ToString());
    }

    [PostgresFact]
    public async Task CreatesOnlyPilotPermissionsAndAllowsConcurrentRepeat()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        var reports = await Task.WhenAll(RegisterAsync(fixture), RegisterAsync(fixture));
        Assert.All(reports, report =>
        {
            Assert.Equal(0, report.ExitCode);
            Assert.Contains("pandesk-t0000-registration-only-v1", report.Output);
            Assert.DoesNotContain(Secret, report.Output);
        });

        using var scope = fixture.Host.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var desktop = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(ClientId));
        Assert.True(await apps.HasClientTypeAsync(desktop, ClientTypes.Public));
        Assert.Equal(new[] { Issuer + "connect/native/callback" }, await apps.GetRedirectUrisAsync(desktop));
        Assert.Equal(new[] { Requirements.Features.ProofKeyForCodeExchange }, await apps.GetRequirementsAsync(desktop));
        Assert.Equal(new[]
        {
            Permissions.Endpoints.Authorization, Permissions.Endpoints.Token, Permissions.Endpoints.Revocation,
            Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code,
            Permissions.Prefixes.Scope + PandeskCustomerRead.Scope,
        }.Order(StringComparer.Ordinal), (await apps.GetPermissionsAsync(desktop)).Order(StringComparer.Ordinal));

        var introspector = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(PandeskCustomerRead.IntrospectionClientId));
        Assert.True(await apps.HasClientTypeAsync(introspector, ClientTypes.Confidential));
        Assert.Equal(new[] { Permissions.Endpoints.Introspection }, await apps.GetPermissionsAsync(introspector));
        Assert.True(await apps.ValidateClientSecretAsync(introspector, Secret));

        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var readScope = Assert.IsAssignableFrom<object>(await scopes.FindByNameAsync(PandeskCustomerRead.Scope));
        Assert.Equal(new[] { PandeskCustomerRead.Audience, PandeskCustomerRead.IntrospectionAudience }.Order(StringComparer.Ordinal),
            (await scopes.GetResourcesAsync(readScope)).Order(StringComparer.Ordinal));
    }

    [PostgresFact]
    public async Task DifferentExistingSecretRollsBackNewScopeAndDesktop()
    {
        const string existingSecret = Secret + "-existing";
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        using var scope = fixture.Host.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = PandeskCustomerRead.IntrospectionClientId,
            ClientType = ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
            ClientSecret = existingSecret,
            Permissions = { Permissions.Endpoints.Introspection },
        });

        var result = await RegisterAsync(fixture);
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("pandesk_registration_conflict", result.Output);
        Assert.DoesNotContain(Secret, result.Output);

        using var verify = fixture.Host.Services.CreateScope();
        var finalApps = verify.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = verify.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        Assert.Null(await scopes.FindByNameAsync(PandeskCustomerRead.Scope));
        Assert.Null(await finalApps.FindByClientIdAsync(ClientId));
        var introspector = Assert.IsAssignableFrom<object>(await finalApps.FindByClientIdAsync(PandeskCustomerRead.IntrospectionClientId));
        Assert.True(await finalApps.ValidateClientSecretAsync(introspector, existingSecret));
    }

    [PostgresFact]
    public async Task Resource_registration_creates_only_the_separate_client_and_scope()
    {
        const string resourceArgument = "--register-native-resource-only";
        const string resourceClient = "dedicated-native-registration-fixture";
        const string resourceScope = "fixture.native.api";
        const string resource = "Auth:NativeLogin:ResourceAccess:";
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        var original = await RegisterAsync(fixture);
        Assert.Equal(0, original.ExitCode);
        var configuration = Settings(fixture.ConnectionString);
        configuration[resource + "ClientId"] = resourceClient;
        configuration[resource + "Scope"] = resourceScope;
        configuration[resource + "Enabled"] = "false";
        configuration[resource + "Revision"] = Guid.NewGuid().ToString("D");
        configuration[resource + "Audiences:0"] = PandeskCustomerRead.Audience;
        configuration[resource + "Audiences:1"] = PandeskCustomerRead.IntrospectionAudience;
        var environment = fixture.Host.Services.GetRequiredService<IHostEnvironment>();
        using var output = new StringWriter();
        Assert.Equal(0, await PandeskPilotRegistrationCommand.RunAsync([resourceArgument], configuration, environment, output));
        Assert.Equal(0, await PandeskPilotRegistrationCommand.RunAsync([resourceArgument], configuration, environment, output));

        var receipts = output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, receipts.Length);
        Assert.Equal(receipts[0], receipts[1]);
        using var receipt = JsonDocument.Parse(receipts[0]);
        var result = receipt.RootElement;
        Assert.Equal(1, result.GetProperty("schema").GetInt32());
        Assert.True(result.GetProperty("valid").GetBoolean());
        Assert.Equal("native-resource-registration-only-v1", result.GetProperty("operation").GetString());
        Assert.Equal(resourceClient, result.GetProperty("clientId").GetString());
        Assert.Equal(Issuer, result.GetProperty("issuer").GetString());
        Assert.Equal(configuration[resource + "Revision"], result.GetProperty("revision").GetString());
        Assert.Equal(resourceScope, result.GetProperty("scope").GetString());
        Assert.Equal(new[] { PandeskCustomerRead.Audience, PandeskCustomerRead.IntrospectionAudience },
            result.GetProperty("audiences").EnumerateArray().Select(audience => audience.GetString()));
        Assert.Equal(8, result.EnumerateObject().Count());
        Assert.DoesNotContain(Secret, output.ToString());
        Assert.DoesNotContain(fixture.ConnectionString, output.ToString());

        output.GetStringBuilder().Clear();
        configuration[resource + "Enabled"] = "true";
        Assert.Equal(2, await PandeskPilotRegistrationCommand.RunAsync([resourceArgument], configuration, environment, output));
        Assert.Contains("native_resource_registration_input_invalid", output.ToString());
        Assert.DoesNotContain("native-resource-registration-only-v1", output.ToString());
        configuration[resource + "Enabled"] = "false";

        using var scope = fixture.Host.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var resourceApp = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(resourceClient));
        var reader = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(ClientId));
        Assert.True(await apps.HasClientTypeAsync(resourceApp, ClientTypes.Public));
        Assert.True(await apps.HasRequirementAsync(resourceApp, Requirements.Features.ProofKeyForCodeExchange));
        Assert.True(await apps.HasPermissionAsync(resourceApp, Permissions.Prefixes.Scope + resourceScope));
        Assert.False(await apps.HasPermissionAsync(resourceApp, Permissions.Prefixes.Scope + PandeskCustomerRead.Scope));
        Assert.False(await apps.HasPermissionAsync(reader, Permissions.Prefixes.Scope + resourceScope));

        configuration[resource + "Audiences:0"] = "conflicting-audience";
        Assert.Equal(2, await PandeskPilotRegistrationCommand.RunAsync([resourceArgument], configuration, environment, output));
        Assert.Contains("pandesk_registration_conflict", output.ToString());
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var registered = Assert.IsAssignableFrom<object>(await scopes.FindByNameAsync(resourceScope));
        Assert.Contains(PandeskCustomerRead.Audience, await scopes.GetResourcesAsync(registered));
        Assert.DoesNotContain(Secret, output.ToString());
    }

    [PostgresFact]
    public async Task Existing_quote_and_sales_registrations_survive_primary_registration_and_a_new_sales_revision()
    {
        const string prefix = "Auth:NativeLogin:ResourceAccess:";
        const string quoteClient = "pandesk-t0000-quote";
        const string quoteScope = "oasis.pandesk.api";
        const string salesClient = "pandesk-t0000-sales-read";
        const string salesScope = "oasis.pandesk.sales.read";

        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        var environment = fixture.Host.Services.GetRequiredService<IHostEnvironment>();
        var config = Settings(fixture.ConnectionString);
        config[prefix + "Enabled"] = "false";
        config[prefix + "Audiences:0"] = PandeskCustomerRead.Audience;
        config[prefix + "Audiences:1"] = PandeskCustomerRead.IntrospectionAudience;

        async Task<string> RegisterResource(string client, string grantedScope, Guid revision)
        {
            config[prefix + "ClientId"] = client;
            config[prefix + "Scope"] = grantedScope;
            config[prefix + "Revision"] = revision.ToString("D");
            using var output = new StringWriter();
            Assert.Equal(0, await PandeskPilotRegistrationCommand.RunAsync(
                ["--register-native-resource-only"], config, environment, output));
            using var receipt = JsonDocument.Parse(output.ToString());
            var row = receipt.RootElement;
            Assert.True(row.GetProperty("valid").GetBoolean());
            Assert.Equal(client, row.GetProperty("clientId").GetString());
            Assert.Equal(grantedScope, row.GetProperty("scope").GetString());
            Assert.Equal(revision.ToString("D"), row.GetProperty("revision").GetString());
            Assert.Equal(new[] { PandeskCustomerRead.Audience, PandeskCustomerRead.IntrospectionAudience },
                row.GetProperty("audiences").EnumerateArray().Select(x => x.GetString()));
            return output.ToString();
        }

        var quoteRevision = Guid.NewGuid();
        var quoteReceipt = await RegisterResource(quoteClient, quoteScope, quoteRevision);
        var salesRevision = Guid.NewGuid();
        var salesReceipt = await RegisterResource(salesClient, salesScope, salesRevision);

        using var before = fixture.Host.Services.CreateScope();
        var previousApps = before.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var previousSales = Assert.IsAssignableFrom<object>(await previousApps.FindByClientIdAsync(salesClient));
        var previousSalesId = await previousApps.GetIdAsync(previousSales);

        Assert.Equal(0, (await RegisterAsync(fixture)).ExitCode);
        var newRevision = Guid.NewGuid();
        var refreshedReceipt = await RegisterResource(salesClient, salesScope, newRevision);
        Assert.NotEqual(salesReceipt, refreshedReceipt);
        Assert.Equal(refreshedReceipt, await RegisterResource(salesClient, salesScope, newRevision));
        Assert.Equal(quoteReceipt, await RegisterResource(quoteClient, quoteScope, quoteRevision));

        using var read = fixture.Host.Services.CreateScope();
        var apps = read.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = read.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        foreach (var (clientId, scope) in new[]
        {
            (ClientId, PandeskCustomerRead.Scope),
            (quoteClient, quoteScope),
            (salesClient, salesScope),
        })
        {
            var client = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(clientId));
            if (clientId == salesClient)
                Assert.Equal(previousSalesId, await apps.GetIdAsync(client));
            Assert.True(await apps.HasClientTypeAsync(client, ClientTypes.Public));
            Assert.True(await apps.HasRequirementAsync(client, Requirements.Features.ProofKeyForCodeExchange));
            var permissions = await apps.GetPermissionsAsync(client);
            Assert.Equal(new[] { Permissions.Prefixes.Scope + scope },
                permissions.Where(permission => permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal)));
            var grant = Assert.IsAssignableFrom<object>(await scopes.FindByNameAsync(scope));
            Assert.Equal(new[] { PandeskCustomerRead.Audience, PandeskCustomerRead.IntrospectionAudience },
                (await scopes.GetResourcesAsync(grant)).Order(StringComparer.Ordinal));
        }

        var introspector = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(PandeskCustomerRead.IntrospectionClientId));
        Assert.Equal(new[] { Permissions.Endpoints.Introspection }, await apps.GetPermissionsAsync(introspector));
        Assert.True(await apps.ValidateClientSecretAsync(introspector, Secret));
    }

    private static IConfiguration Settings(string connection) => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = Issuer,
            ["ConnectionStrings:Migration"] = connection,
            ["Auth:NativeLogin:ClientId"] = ClientId,
            ["Auth:NativeLogin:T0000Pilot:IntrospectionClientSecret"] = Secret,
        })
        .Build();

    private static async Task<(int ExitCode, string Output)> RegisterAsync(SecurityProtocolFixture fixture)
    {
        using var output = new StringWriter();
        var environment = fixture.Host.Services.GetRequiredService<IHostEnvironment>();
        var code = await PandeskPilotRegistrationCommand.RunAsync([Argument], Settings(fixture.ConnectionString), environment, output);
        return (code, output.ToString());
    }
}
