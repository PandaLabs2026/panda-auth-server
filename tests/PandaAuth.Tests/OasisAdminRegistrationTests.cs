using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class OasisAdminRegistrationTests
{
    private const string Command = "--register-oasis-admin-t0000-only";
    private const string Repair = "--repair-cloud-console-web-pkce-only";
    private const string Prefix = "Auth:OasisAdminRegistration:";

    private static IHostEnvironment Environment() => new HostApplicationBuilder(new HostApplicationBuilderSettings
        { EnvironmentName = Environments.Development, DisableDefaults = true }).Environment;

    private static IConfiguration Settings(string connection, bool enabled = true, string? issuer = null, bool repairEnabled = false)
        => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = issuer ?? PandaMadeScopes.CloudIssuer,
            ["Auth:Seed:Enabled"] = "false",
            ["ConnectionStrings:Migration"] = connection,
            [Prefix + "Enabled"] = enabled.ToString(),
            [Prefix + "ConsolePkceRepairEnabled"] = repairEnabled.ToString(),
            [Prefix + "ManagementClientSecret"] = new string('m', 40),
            [Prefix + "OasisIntrospectionClientSecret"] = new string('a', 40),
            [Prefix + "OperatorIntrospectionClientSecret"] = new string('o', 40),
        }).Build();

    [Fact]
    public async Task Command_rejects_mixed_arguments_and_closed_or_wrong_issuer_configuration()
    {
        const string connection = "Host=invalid;Password=registration-sentinel";
        using var output = new StringWriter();
        Assert.True(OasisAdminRegistrationCommand.IsRequested([Command, "--migrate"]));
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Command, "--migrate"],
            Settings(connection), Environment(), output));
        Assert.Contains("command_invalid", output.ToString());
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Command],
            Settings(connection, enabled: false), Environment(), output));
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Command],
            Settings(connection, issuer: "https://wrong.invalid/"), Environment(), output));
        Assert.Contains("oasis_admin_registration_closed", output.ToString());
        Assert.DoesNotContain("registration-sentinel", output.ToString());
    }

    [Fact]
    public async Task Console_pkce_repair_has_its_own_closed_flag_and_rejects_mixed_commands()
    {
        const string connection = "Host=invalid;Password=repair-sentinel";
        using var output = new StringWriter();
        Assert.True(OasisAdminRegistrationCommand.IsRequested([Repair]));
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Repair, Command],
            Settings(connection, repairEnabled: true), Environment(), output));
        Assert.Contains("command_invalid", output.ToString());
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Repair],
            Settings(connection, enabled: true), Environment(), output));
        Assert.Contains("console_pkce_repair_closed", output.ToString());
        Assert.DoesNotContain("repair-sentinel", output.ToString());
    }

    [PostgresFact]
    public async Task Operator_role_is_opt_in_idempotent_and_never_assigns_membership()
    {
        const string command = "--register-oasis-admin-operator-role-only";
        Assert.True(OasisAdminRegistrationCommand.IsRequested([command]));
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var config = Settings(db.Database.GetConnectionString()!, enabled: false);
        using var output = new StringWriter();
        Task<int> Run() => OasisAdminRegistrationCommand.RunAsync([command], config, Environment(), output);
        Assert.Equal(2, await Run());
        config[Prefix + "OperatorRoleRegistrationEnabled"] = "true";
        config[Prefix + "ManagementClientSecret"] = null;
        Assert.Equal(0, await Run());
        Assert.Contains("\"changed\":true", output.ToString());
        output.GetStringBuilder().Clear();
        Assert.Equal(0, await Run());
        Assert.Contains("\"changed\":false", output.ToString());
        var role = await db.Roles.SingleAsync();
        Assert.Equal("oasis-admin-operator", role.Name);
        Assert.Empty(await db.UserRoles.ToListAsync());
        role.Name = "OASIS-ADMIN-OPERATOR";
        await db.SaveChangesAsync();
        Assert.Equal(2, await Run());
        Assert.Equal(role.Name, (await db.Roles.AsNoTracking().SingleAsync()).Name);
    }

    [PostgresFact]
    public async Task Console_pkce_repair_changes_only_requirements_and_is_idempotent()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var apps = db.Set<OpenIddictEntityFrameworkCoreApplication>();
        var web = await apps.SingleAsync(a => a.ClientId == FirstPartyClients.CloudConsoleWeb);
        web.Requirements = "[\"ft:other-existing-requirement\"]";
        await db.SaveChangesAsync();
        var before = await apps.AsNoTracking().SingleAsync(a => a.Id == web.Id);
        var otherCount = await apps.CountAsync();
        var scopeCount = await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync();
        using var output = new StringWriter();
        var connection = db.Database.GetConnectionString()!;

        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Command], Settings(connection), Environment(), output));
        output.GetStringBuilder().Clear();
        var config = Settings(connection, enabled: false, repairEnabled: true);
        config[Prefix + "ManagementClientSecret"] = null;
        config[Prefix + "OasisIntrospectionClientSecret"] = null;
        config[Prefix + "OperatorIntrospectionClientSecret"] = null;
        Assert.Equal(0, await OasisAdminRegistrationCommand.RunAsync([Repair], config, Environment(), output));
        Assert.Contains("\"changed\":true", output.ToString());

        var after = await apps.AsNoTracking().SingleAsync(a => a.Id == web.Id);
        Assert.Equal(before.ClientSecret, after.ClientSecret);
        Assert.Equal(before.RedirectUris, after.RedirectUris);
        Assert.Equal(before.PostLogoutRedirectUris, after.PostLogoutRedirectUris);
        Assert.Equal(before.Permissions, after.Permissions);
        Assert.Equal(before.Settings, after.Settings);
        Assert.Equal(before.Properties, after.Properties);
        Assert.Equal(before.DisplayName, after.DisplayName);
        Assert.Equal(new[] { "ft:other-existing-requirement", Requirements.Features.ProofKeyForCodeExchange },
            JsonSerializer.Deserialize<string[]>(after.Requirements!));
        Assert.Equal(otherCount, await apps.CountAsync());
        Assert.Equal(scopeCount, await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());

        output.GetStringBuilder().Clear();
        Assert.Equal(0, await OasisAdminRegistrationCommand.RunAsync([Repair], config, Environment(), output));
        Assert.Contains("\"changed\":false", output.ToString());
        var repeated = await apps.AsNoTracking().SingleAsync(a => a.Id == web.Id);
        Assert.Equal(after.ConcurrencyToken, repeated.ConcurrencyToken);
        Assert.Equal(after.Requirements, repeated.Requirements);
    }

    [PostgresFact]
    public async Task Console_pkce_repair_refuses_unexpected_machine_permissions()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var apps = db.Set<OpenIddictEntityFrameworkCoreApplication>();
        var web = await apps.SingleAsync(a => a.ClientId == FirstPartyClients.CloudConsoleWeb);
        web.Requirements = null;
        web.Permissions = JsonSerializer.Serialize(
            JsonSerializer.Deserialize<string[]>(web.Permissions!)!.Append(Permissions.GrantTypes.ClientCredentials));
        await db.SaveChangesAsync();

        using var output = new StringWriter();
        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Repair],
            Settings(db.Database.GetConnectionString()!, repairEnabled: true), Environment(), output));
        var reread = await apps.AsNoTracking().SingleAsync(a => a.Id == web.Id);
        Assert.Null(reread.Requirements);
        Assert.Equal(web.Permissions, reread.Permissions);
    }

    [PostgresFact]
    public async Task Registration_is_exact_idempotent_and_preserves_the_existing_console_web_client()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var apps = db.Set<OpenIddictEntityFrameworkCoreApplication>();
        var scopes = db.Set<OpenIddictEntityFrameworkCoreScope>();
        var original = await apps.AsNoTracking().SingleAsync(a => a.ClientId == FirstPartyClients.CloudConsoleWeb);
        using var output = new StringWriter();
        for (var i = 0; i < 2; i++)
            Assert.Equal(0, await OasisAdminRegistrationCommand.RunAsync([Command],
                Settings(db.Database.GetConnectionString()!), Environment(), output));

        var web = await apps.AsNoTracking().SingleAsync(a => a.ClientId == original.ClientId);
        Assert.True(web.ClientSecret == original.ClientSecret);
        Assert.Equal(original.RedirectUris, web.RedirectUris);
        Assert.Equal(original.PostLogoutRedirectUris, web.PostLogoutRedirectUris);
        Assert.Contains(Permissions.Prefixes.Scope + "platform.application.operator", web.Permissions);
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, web.Permissions);
        Assert.DoesNotContain(Permissions.Endpoints.Introspection, web.Permissions);

        var management = await apps.AsNoTracking().SingleAsync(a => a.ClientId == "oasis-admin-t0000-manager");
        Assert.Contains(Permissions.GrantTypes.ClientCredentials, management.Permissions);
        Assert.Contains(Permissions.Prefixes.Scope + "oasis.admin.grants.write", management.Permissions);
        Assert.DoesNotContain(Permissions.Endpoints.Introspection, management.Permissions);
        Assert.Equal(3, await apps.CountAsync(a => a.ClientId != null && (
            a.ClientId == "oasis-admin-t0000-manager" ||
            a.ClientId == "oasis-admin-t0000-introspector" ||
            a.ClientId == "oasis-admin-console-operator-introspector")));
        Assert.Equal(3, await scopes.CountAsync(s => s.Name == "oasis.admin.grants.read" ||
            s.Name == "oasis.admin.grants.write" || s.Name == "platform.application.operator"));
        Assert.DoesNotContain(new string('m', 40), output.ToString());
    }

    [PostgresFact]
    public async Task A_conflicting_scope_aborts_the_entire_registration()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var scopes = db.Set<OpenIddictEntityFrameworkCoreScope>();
        scopes.Add(new OpenIddictEntityFrameworkCoreScope
        {
            Name = "oasis.admin.grants.write", Resources = "[\"foreign-audience\"]",
        });
        await db.SaveChangesAsync();
        using var output = new StringWriter();

        Assert.Equal(2, await OasisAdminRegistrationCommand.RunAsync([Command],
            Settings(db.Database.GetConnectionString()!), Environment(), output));

        Assert.False(await scopes.AsNoTracking().AnyAsync(s => s.Name == "oasis.admin.grants.read"));
        Assert.False(await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking()
            .AnyAsync(a => a.ClientId == "oasis-admin-t0000-manager"));
        var conflicting = await scopes.AsNoTracking().SingleAsync(s => s.Name == "oasis.admin.grants.write");
        Assert.Equal("[\"foreign-audience\"]", conflicting.Resources);
    }

    [PostgresFact]
    public async Task Registered_credentials_keep_machine_and_console_operator_tokens_separate()
    {
        await using var fixture = await CloudControlProtocolTests.Fixture.CreateAsync(registration: async connection =>
        {
            using var output = new StringWriter();
            Assert.Equal(0, await OasisAdminRegistrationCommand.RunAsync([Command],
                Settings(connection), Environment(), output));
        });
        using var browser = fixture.Browser();
        const string read = "oasis.admin.grants.read";
        const string write = "oasis.admin.grants.write";
        const string operatorScope = "platform.application.operator";
        using var machineResponse = await ClientCredentials(browser, FirstPartyClients.OasisAdminManager,
            new string('m', 40), read + " " + write);
        Assert.Equal(HttpStatusCode.OK, machineResponse.StatusCode);
        using var machineJson = JsonDocument.Parse(await machineResponse.Content.ReadAsStringAsync());
        var machine = machineJson.RootElement.GetProperty("access_token").GetString()!;

        var machineClaims = await Introspect(browser, machine, FirstPartyClients.OasisAdminIntrospector, new string('a', 40));
        Assert.True(machineClaims.GetProperty("active").GetBoolean());
        Assert.Equal(PandaMadeScopes.CloudIssuer, machineClaims.GetProperty("iss").GetString());
        Assert.Equal(FirstPartyClients.OasisAdminManager, machineClaims.GetProperty("client_id").GetString());
        Assert.Equal("machine", machineClaims.GetProperty("subject_type").GetString());
        Assert.Equal(new[] { FirstPartyClients.OasisAdminIntrospector }, Audiences(machineClaims));
        Assert.Equal(new[] { read, write }, machineClaims.GetProperty("scope").GetString()!.Split(' ').Order());

        var human = await fixture.TokenAsync(browser, FirstPartyClients.CloudConsoleWeb, [operatorScope]);
        var humanClaims = await Introspect(browser, human.Access, FirstPartyClients.OasisAdminOperatorIntrospector, new string('o', 40));
        Assert.True(humanClaims.GetProperty("active").GetBoolean());
        Assert.Equal("human", humanClaims.GetProperty("subject_type").GetString());
        Assert.Equal(FirstPartyClients.CloudConsoleWeb, humanClaims.GetProperty("client_id").GetString());
        Assert.Equal(new[] { FirstPartyClients.OasisAdminOperatorIntrospector }, Audiences(humanClaims));
        Assert.Contains(operatorScope, humanClaims.GetProperty("scope").GetString()!.Split(' '));
        Assert.False((await Introspect(browser, machine, FirstPartyClients.OasisAdminOperatorIntrospector, new string('o', 40)))
            .GetProperty("active").GetBoolean());
        Assert.False((await Introspect(browser, human.Access, FirstPartyClients.OasisAdminIntrospector, new string('a', 40)))
            .GetProperty("active").GetBoolean());

        using var wrongMachineScope = await ClientCredentials(browser, FirstPartyClients.OasisAdminManager,
            new string('m', 40), operatorScope);
        Assert.Equal(HttpStatusCode.BadRequest, wrongMachineScope.StatusCode);
        using var wrongWebGrant = await ClientCredentials(browser, FirstPartyClients.CloudConsoleWeb,
            "existing-fixture-secret", read);
        Assert.Equal(HttpStatusCode.BadRequest, wrongWebGrant.StatusCode);
    }

    private static string?[] Audiences(JsonElement claims)
    {
        var audience = claims.GetProperty("aud");
        return audience.ValueKind == JsonValueKind.Array
            ? audience.EnumerateArray().Select(value => value.GetString()).ToArray()
            : [audience.GetString()];
    }

    private static Task<HttpResponseMessage> ClientCredentials(HttpClient browser, string client, string secret, string scope)
        => browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = client, ["client_secret"] = secret, ["scope"] = scope,
        }));

    private static async Task<JsonElement> Introspect(HttpClient browser, string token, string client, string secret)
    {
        using var response = await browser.PostAsync("/connect/introspect", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = client, ["client_secret"] = secret, ["token"] = token,
        }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return json.RootElement.Clone();
    }
}
