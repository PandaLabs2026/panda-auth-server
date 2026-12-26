using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class CloudControlRegistrationTests
{
    [Fact]
    public void AuditFailureCodesAreFixedAndDoNotIncludeExceptionDetails()
    {
        const string privateDetail = "private-fixture";
        (Exception Error, string Code)[] cases =
        [
            (new InvalidOperationException("CLOUD_CONTROL_CONSOLE_SCOPE_CLIENT_DRIFT"), "cloud_control_audit_client_drift"),
            (new InvalidOperationException("CLOUD_CONTROL_SCOPE_RESOURCE_DRIFT"), "cloud_control_audit_scope_drift"),
            (new PostgresException(privateDetail, "FATAL", "FATAL", "28P01"), "cloud_control_audit_pg_authentication"),
            (new PostgresException(privateDetail, "ERROR", "ERROR", "42501"), "cloud_control_audit_pg_permission"),
            (new PostgresException(privateDetail, "FATAL", "FATAL", "08006"), "cloud_control_audit_pg_connection"),
            (new NpgsqlException(privateDetail, new SocketException()), "cloud_control_audit_pg_connection"),
            (new ArgumentException(privateDetail), "cloud_control_audit_configuration"),
            (new InvalidOperationException(privateDetail), "cloud_control_registration_failed"),
        ];
        foreach (var (error, expected) in cases)
        {
            var code = CloudControlRegistrationCommand.AuditFailureCode(error);
            Assert.Equal(expected, code);
            Assert.DoesNotContain(privateDetail, code, StringComparison.Ordinal);
        }
    }

    private static IHostEnvironment Environment() => new HostApplicationBuilder(new HostApplicationBuilderSettings
        { EnvironmentName=Environments.Development, DisableDefaults=true }).Environment;
    private static IConfiguration Config(string connection, bool? enabled=true, string issuer=PandaMadeScopes.CloudIssuer,
        bool consoleOnly=false) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>
        {
            ["ConnectionStrings:Migration"]=connection, ["Auth:Issuer"]=issuer,
            ["Auth:CloudControl:Enabled"]=enabled?.ToString(), ["Auth:Seed:Enabled"]="false",
            ["Auth:CloudControl:ConsoleReadAndCheckOnly"]=consoleOnly.ToString()
        }).Build();

    internal const string Health = "--register-cloud-control-console-executor-health";
    internal static IConfiguration HealthConfig(string connection, string folder)
    {
        var config = Config(connection);
        config["Auth:CloudControl:ConsoleExecutorHealthOnly"] = "true";
        config["PANDA_AUTH_CONSOLE_JOURNAL"] = folder;
        config["PANDA_AUTH_CONSOLE_ATTEMPT"] = Guid.NewGuid().ToString("N");
        config["PANDA_AUTH_CLIENT_AUDIT_CONNECTION"] = connection;
        return config;
    }

    internal static Task<int> Registration(string arg, IConfiguration config) =>
        CloudControlRegistrationCommand.RunAsync([arg], config, Environment(), TextWriter.Null);

    [PostgresFact]
    public async Task ExecutorHealthBatchRequiresExistingReaderAndRecoversExactlyThreePermissions()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var connection = db.Database.GetConnectionString()!;
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var config = HealthConfig(connection, folder.FullName);
            Task<int> Run(string suffix) => Registration(Health + suffix, config);
            Assert.Equal(2, await Run("-batch"));
            Assert.Empty(folder.GetFiles());
            var p0 = Config(connection, consoleOnly: true);
            Assert.Equal(0, await Registration(CloudControlRegistrationCommand.ConsoleArgument, p0));
            var before = await SnapshotAsync(db);
            Assert.Equal(2, await Registration(Health + "-batch", p0));
            Assert.Equal(2, await Registration(CloudControlRegistrationCommand.Argument, config));
            Assert.Equal(2, await Run(""));
            Assert.Equal(0, await Run("-audit"));
            Assert.Empty(folder.GetFiles());
            Assert.Equal(0, await Run("-batch"));
            var bytes = await File.ReadAllBytesAsync(Assert.Single(folder.GetFiles()).FullName);
            config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"] = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes));
            var after = await SnapshotAsync(db);
            foreach (var (key, original) in before)
            {
                Assert.Equal(original.ClientSecret, after[key].ClientSecret);
                if (key != FirstPartyClients.CloudConsoleWeb)
                {
                    Assert.Equal(original.ConcurrencyToken, after[key].ConcurrencyToken);
                    continue;
                }
                static string[] PermissionsOf(OpenIddictEntityFrameworkCoreApplication app) =>
                    System.Text.Json.JsonSerializer.Deserialize<string[]>(app.Permissions!)!;
                Assert.Empty(PermissionsOf(original).Except(PermissionsOf(after[key])));
                Assert.Equal(new[] { "scp:cloud.resources.manage", "scp:fleet.approve", "scp:fleet.platform.operate" },
                    PermissionsOf(after[key]).Except(PermissionsOf(original)).Order(StringComparer.Ordinal));
            }
            Assert.Equal(2, await Registration(Health + "-batch", HealthConfig(connection, folder.FullName)));
            Assert.Equal(2, await Registration(CloudControlRegistrationCommand.Recover, config));
            Assert.Equal(0, await Run("-recover"));
            Assert.Equal(2, await Run("-recover"));
            Assert.False(await db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
                .AnyAsync(x => x.Name == CloudControlScopes.ResourcesManage));
            foreach (var (key, row) in await SnapshotAsync(db)) Assert.Equal(before[key].Permissions, row.Permissions);
            Assert.Equal(0, await Registration(CloudControlRegistrationCommand.ConsoleArgument, p0));
        }
        finally { folder.Delete(true); }
    }

    [PostgresTheory]
    [InlineData("wrong-audience")]
    [InlineData("missing-approve")]
    [InlineData("changed-after")]
    public async Task ExecutorHealthBatchRejectsFleetScopeDrift(string scenario)
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await PrepareAsync(scope.ServiceProvider);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var connection = db.Database.GetConnectionString()!;
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var config = HealthConfig(connection, folder.FullName);
            Assert.Equal(0, await Registration(CloudControlRegistrationCommand.ConsoleArgument, Config(connection, consoleOnly:true)));
            if (scenario == "changed-after")
            {
                Assert.Equal(0, await Registration(Health+"-batch", config));
                config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"] = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(
                    await File.ReadAllBytesAsync(Assert.Single(folder.GetFiles()).FullName)));
                await db.Database.ExecuteSqlRawAsync("""UPDATE public."OpenIddictScopes" SET "DisplayName"='changed' WHERE "Name"='fleet.approve'""");
            }
            else if (scenario == "missing-approve")
                await db.Database.ExecuteSqlRawAsync("""DELETE FROM public."OpenIddictScopes" WHERE "Name"='fleet.approve'""");
            else
                await db.Database.ExecuteSqlRawAsync("""UPDATE public."OpenIddictScopes" SET "Resources"='["other"]' WHERE "Name"='fleet.platform.operate'""");
            var before = await SnapshotAsync(db);
            Assert.Equal(2, await Registration(Health + (scenario == "changed-after" ? "-recover" : "-batch"), config));
            foreach (var (key, row) in await SnapshotAsync(db)) Assert.Equal(before[key].ConcurrencyToken, row.ConcurrencyToken);
            Assert.Equal(scenario == "changed-after", await db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
                .AnyAsync(x => x.Name == CloudControlScopes.ResourcesManage));
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData("--register-cloud-control-only", "--migrate")]
    [InlineData("--register-cloud-control-unknown")]
    [InlineData(CloudControlRegistrationCommand.ConsoleArgument, CloudControlRegistrationCommand.Argument)]
    public async Task Malformed_command_refuses_before_starting_or_connecting(params string[] args)
    {
        using var output=new StringWriter();
        Assert.True(CloudControlRegistrationCommand.IsRequested(args));
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(args,new ConfigurationBuilder().Build(),Environment(),output));
        Assert.Contains("command_invalid",output.ToString());
    }

    [Theory]
    [InlineData(null,PandaMadeScopes.CloudIssuer)]
    [InlineData(false,PandaMadeScopes.CloudIssuer)]
    [InlineData(true,PandaMadeScopes.RetiredCloudIssuer)]
    [InlineData(true,"https://wrong.invalid/")]
    public async Task Closed_or_wrong_issuer_refuses_without_connection_details(bool? enabled,string issuer)
    {
        using var output=new StringWriter();const string sensitive="Host=not-a-database;Password=must-not-appear";
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(sensitive,enabled,issuer),Environment(),output));
        Assert.Contains("cloud_control_registration_closed",output.ToString());
        Assert.DoesNotContain(sensitive,output.ToString());Assert.DoesNotContain("must-not-appear",output.ToString());
    }

    [Theory]
    [InlineData(CloudControlRegistrationCommand.ConsoleArgument, false, true, PandaMadeScopes.CloudIssuer)]
    [InlineData(CloudControlRegistrationCommand.ConsoleArgument, true, false, PandaMadeScopes.CloudIssuer)]
    [InlineData(CloudControlRegistrationCommand.Argument, true, true, PandaMadeScopes.CloudIssuer)]
    [InlineData(CloudControlRegistrationCommand.ConsoleArgument, true, true, PandaMadeScopes.RetiredCloudIssuer)]
    public async Task Console_command_requires_the_explicit_profile_and_exact_issuer(
        string argument, bool enabled, bool consoleOnly, string issuer)
    {
        using var output = new StringWriter();
        var configuration = Config("Host=disabled.invalid;Password=fixture", enabled, issuer, consoleOnly);
        Assert.Equal(2, await CloudControlRegistrationCommand.RunAsync([argument], configuration, Environment(), output));
        Assert.Contains("cloud_control_registration_closed", output.ToString());
        Assert.DoesNotContain("disabled.invalid", output.ToString());
    }

    [PostgresFact]
    public async Task Audited_batch_recovers_only_its_delta_and_refuses_replay_or_drift()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        await PrepareAsync(services);
        var db = services.GetRequiredService<PandaAuthDbContext>();
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name=CloudControlScopes.ResourcesRead,
            Resources={CloudControlScopes.Audience} });
        var apps = services.GetRequiredService<IOpenIddictApplicationManager>();
        var client = (await apps.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb))!;
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor,client);
        descriptor.Permissions.Add(Permissions.Prefixes.Scope + CloudControlScopes.ResourcesRead);
        await apps.PopulateAsync(client,descriptor);
        await apps.UpdateAsync(client);
        var baseline = await SnapshotAsync(db);
        var config = Config(db.Database.GetConnectionString()!, consoleOnly:true);
        var folder = Directory.CreateTempSubdirectory();
        config["PANDA_AUTH_CONSOLE_JOURNAL"] = folder.FullName;
        config["PANDA_AUTH_CLIENT_AUDIT_CONNECTION"] = db.Database.GetConnectionString();
        using var output = new StringWriter();
        Task<int> Run(string arg) => CloudControlRegistrationCommand.RunAsync([arg], config, Environment(), output);
        try
        {
            Assert.Equal(0, await Run(CloudControlRegistrationCommand.Audit));
            using var audit = System.Text.Json.JsonDocument.Parse(output.ToString());
            Assert.Equal(4, audit.RootElement.EnumerateObject().Count());
            Assert.Equal(1, audit.RootElement.GetProperty("scopes").GetInt32());
            Assert.Equal(1, audit.RootElement.GetProperty("permissions").GetInt32());
            Assert.Empty(folder.GetFiles());
            Assert.Equal(baseline[FirstPartyClients.CloudConsoleWeb].ConcurrencyToken,
                (await SnapshotAsync(db))[FirstPartyClients.CloudConsoleWeb].ConcurrencyToken);
            // Separate command providers mutate the database. Bypass the fixture manager's negative cache.
            foreach (var drift in new[] { false, true })
            {
                var id = Guid.NewGuid().ToString("N");
                config["PANDA_AUTH_CONSOLE_ATTEMPT"] = id;
                Assert.Equal(0, await Run(CloudControlRegistrationCommand.Apply));
                Assert.Equal(2, await Run(CloudControlRegistrationCommand.Apply));
                var bytes = await File.ReadAllBytesAsync(Path.Combine(folder.FullName, id + ".json"));
                config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"] = new string('0', 64);
                Assert.Equal(2, await Run(CloudControlRegistrationCommand.Recover));
                config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"] =
                    Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes));
                if (drift)
                {
                    await db.Database.ExecuteSqlInterpolatedAsync($"""
                        UPDATE public."OpenIddictApplications" SET "DisplayName" = 'changed'
                        WHERE "ClientId" = {FirstPartyClients.CloudConsoleWeb}
                        """);
                    Assert.Equal(2, await Run(CloudControlRegistrationCommand.Recover));
                    Assert.True(await db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
                        .AnyAsync(row => row.Name == CloudControlScopes.HealthCheck));
                    break;
                }
                Assert.Equal(0, await Run(CloudControlRegistrationCommand.Recover));
                Assert.Equal(2, await Run(CloudControlRegistrationCommand.Recover));
                Assert.False(await db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
                        .AnyAsync(row => row.Name == CloudControlScopes.HealthCheck));
                Assert.True(await db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
                        .AnyAsync(row => row.Name == CloudControlScopes.ResourcesRead));
                foreach (var (key, row) in await SnapshotAsync(db))
                {
                    Assert.Equal(baseline[key].Permissions, row.Permissions);
                    Assert.True(baseline[key].ClientSecret == row.ClientSecret);
                }
            }
            Assert.DoesNotContain("fixture-secret", output.ToString());
        }
        finally { folder.Delete(true); }
    }

    [PostgresFact]
    public async Task Console_profile_writes_only_its_two_scopes_and_is_idempotent()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        await PrepareAsync(services);
        var db = services.GetRequiredService<PandaAuthDbContext>();
        var baseline = await SnapshotAsync(db);
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        var baselineScopeCount = await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync();
        var configuration = Config(db.Database.GetConnectionString()!, consoleOnly:true);
        using var output = new StringWriter();

        Assert.Equal(0, await CloudControlRegistrationCommand.RunAsync(
            [CloudControlRegistrationCommand.ConsoleArgument], configuration, Environment(), output));
        Assert.Contains("cloud-control-console-read-and-check-registration-v1", output.ToString());
        var first = await SnapshotAsync(db);
        Assert.Equal(baseline.Keys.Order(), first.Keys.Order());
        var console = FirstPartyClients.CloudConsoleWeb;
        foreach (var pair in baseline)
        {
            var prior = pair.Value;
            var current = first[pair.Key];
            Assert.Equal(prior.Id, current.Id);
            Assert.True(prior.ClientSecret == current.ClientSecret, "Stored credential changed.");
            Assert.Equal(prior.RedirectUris, current.RedirectUris);
            Assert.Equal(prior.PostLogoutRedirectUris, current.PostLogoutRedirectUris);
            Assert.Equal(prior.Requirements, current.Requirements);
            Assert.Equal(prior.Properties, current.Properties);
            if (pair.Key != console)
            {
                Assert.Equal(prior.Permissions, current.Permissions);
                Assert.Equal(prior.ConcurrencyToken, current.ConcurrencyToken);
            }
        }

        var additions = new[] {CloudControlScopes.ResourcesRead, CloudControlScopes.HealthCheck};
        var beforePermissions = System.Text.Json.JsonSerializer.Deserialize<string[]>(baseline[console].Permissions!)!;
        var afterPermissions = System.Text.Json.JsonSerializer.Deserialize<string[]>(first[console].Permissions!)!;
        Assert.Equal(beforePermissions.Concat(additions.Select(name => Permissions.Prefixes.Scope + name)).Order(),
            afterPermissions.Order());
        Assert.Equal(baselineScopeCount + 2, await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
        foreach (var name in additions)
        {
            var resource = await scopes.FindByNameAsync(name);
            Assert.NotNull(resource);
            Assert.Equal(CloudControlScopes.Audience, Assert.Single(await scopes.GetResourcesAsync(resource)));
        }
        Assert.Empty(await db.Users.ToListAsync());
        Assert.Empty(await db.Roles.ToListAsync());

        Assert.Equal(0, await CloudControlRegistrationCommand.RunAsync(
            [CloudControlRegistrationCommand.ConsoleArgument], configuration, Environment(), output));
        foreach (var pair in await SnapshotAsync(db))
            Assert.Equal(first[pair.Key].ConcurrencyToken, pair.Value.ConcurrencyToken);
    }

    [PostgresFact]
    public async Task Console_profile_refuses_an_existing_cross_client_scope_or_a_wrong_audience()
    {
        foreach (var scopeDrift in new[] {false, true})
        {
            await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
            await using var scope = fixture.Services.CreateAsyncScope();
            var services = scope.ServiceProvider;
            await PrepareAsync(services);
            var db = services.GetRequiredService<PandaAuthDbContext>();
            if (scopeDrift)
                await services.GetRequiredService<IOpenIddictScopeManager>().CreateAsync(new OpenIddictScopeDescriptor
                    { Name = CloudControlScopes.HealthCheck, Resources = {"fixture-wrong-audience"} });
            else
            {
                var apps = services.GetRequiredService<IOpenIddictApplicationManager>();
                var app = (await apps.FindByClientIdAsync(FirstPartyClients.FleetAdminWeb))!;
                var descriptor = new OpenIddictApplicationDescriptor();
                await apps.PopulateAsync(descriptor, app);
                descriptor.Permissions.Add(Permissions.Prefixes.Scope + CloudControlScopes.HealthCheck);
                await apps.PopulateAsync(app, descriptor);
                await apps.UpdateAsync(app);
            }
            var baseline = await SnapshotAsync(db);
            var scopeCount = await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync();
            var configuration = Config(db.Database.GetConnectionString()!, consoleOnly:true);
            using var output = new StringWriter();
            Assert.Equal(2, await CloudControlRegistrationCommand.RunAsync(
                [CloudControlRegistrationCommand.ConsoleArgument], configuration, Environment(), output));
            Assert.Equal(scopeCount, await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
            foreach (var pair in await SnapshotAsync(db))
                Assert.Equal(baseline[pair.Key].ConcurrencyToken, pair.Value.ConcurrencyToken);
        }
    }

    [PostgresFact]
    public async Task Exact_existing_clients_gain_only_their_scopes_and_reentry_preserves_credentials_and_rows()
    {
        await using var fixture=await AuthQualityPostgresFixture.CreateAsync();
        await using var scope=fixture.Services.CreateAsyncScope();var services=scope.ServiceProvider;
        await PrepareAsync(services);
        var db=services.GetRequiredService<PandaAuthDbContext>();
        var before=await SnapshotAsync(db);using var output=new StringWriter();
        for(var i=0;i<2;i++)Assert.Equal(0,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        db.ChangeTracker.Clear();var after=await SnapshotAsync(db);
        Assert.Equal(before.Count,after.Count);
        foreach(var client in before.Keys)
        {
            Assert.True(before[client].ClientSecret==after[client].ClientSecret,"stored credential changed");
            Assert.Equal(before[client].RedirectUris,after[client].RedirectUris);
            Assert.Equal(before[client].PostLogoutRedirectUris,after[client].PostLogoutRedirectUris);
            Assert.Equal(before[client].Requirements,after[client].Requirements);
            Assert.Equal(before[client].Properties,after[client].Properties);
        }
        Assert.Equal(before[FirstPartyClients.MeWeb].ConcurrencyToken,after[FirstPartyClients.MeWeb].ConcurrencyToken);
        // Registration is a separate process. A reader created before it can retain
        // cached descriptors; this fresh owning reader verifies the committed state.
        var readers=new ServiceCollection().AddLogging();
        readers.AddDbContext<PandaAuthDbContext>(options=>options.UseNpgsql(db.Database.GetConnectionString()).UseOpenIddict());
        readers.AddOpenIddict().AddCore(options=>{options.DisableEntityCaching();options.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>();});
        await using var readerProvider=readers.BuildServiceProvider();await using var readerScope=readerProvider.CreateAsyncScope();
        var apps=readerScope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        foreach(var (client,expected) in new Dictionary<string,string[]>
        {
            [FirstPartyClients.CloudConsoleWeb]=["cloud.resources.read","cloud.resources.manage","cloud.health.check"],
            [FirstPartyClients.FleetAdminWeb]=["cloud.health.check"],
            [FirstPartyClients.CloudOperationWeb]=["cloud.resources.summary.read"],
            [FirstPartyClients.MeWeb]=[]
        })
        {
            var application=await apps.FindByClientIdAsync(client);Assert.NotNull(application);
            foreach(var name in new[]{"cloud.resources.read","cloud.resources.manage","cloud.resources.summary.read","cloud.health.check"})
                Assert.True(expected.Contains(name)==await apps.HasPermissionAsync(application,Permissions.Prefixes.Scope+name),
                    client+" "+name+" persisted="+after[client].Permissions!.Contains(Permissions.Prefixes.Scope+name,StringComparison.Ordinal));
            Assert.False(await apps.HasPermissionAsync(application,Permissions.GrantTypes.ClientCredentials));
            Assert.Equal(client==FirstPartyClients.CloudOperationWeb,await apps.HasPermissionAsync(application,Permissions.Endpoints.Introspection));
        }
        var console=await apps.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb);Assert.NotNull(console);
        foreach(var name in new[]{"fleet.server.manage","fleet.platform.operate","fleet.approve"})
            Assert.True(await apps.HasPermissionAsync(console,Permissions.Prefixes.Scope+name));
        foreach(var name in new[]{"fleet.allocate","fleet.apply","fleet.retire","fleet.purge"})
            Assert.False(await apps.HasPermissionAsync(console,Permissions.Prefixes.Scope+name));
        var scopes=readerScope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        foreach(var name in new[]{"cloud.resources.read","cloud.resources.manage","cloud.resources.summary.read","cloud.health.check"})
        {
            var resource=await scopes.FindByNameAsync(name);Assert.NotNull(resource);
            Assert.Equal("fleet-api",Assert.Single(await scopes.GetResourcesAsync(resource)));
        }
        Assert.Empty(await db.Users.ToListAsync());Assert.Empty(await db.Roles.ToListAsync());
        var first=after.ToDictionary(x=>x.Key,x=>x.Value.ConcurrencyToken);
        Assert.Equal(0,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        db.ChangeTracker.Clear();foreach(var row in await SnapshotAsync(db))Assert.Equal(first[row.Key],row.Value.ConcurrencyToken);
        Assert.DoesNotContain(db.Database.GetConnectionString()!,output.ToString());
        Assert.DoesNotContain("existing-fixture-secret",output.ToString());
    }

    [PostgresFact]
    public async Task Wrong_scope_resource_rolls_back_the_whole_group_without_rewriting_clients()
    {
        await using var fixture=await AuthQualityPostgresFixture.CreateAsync();await using var scope=fixture.Services.CreateAsyncScope();
        var services=scope.ServiceProvider;await PrepareAsync(services);
        var db=services.GetRequiredService<PandaAuthDbContext>();var before=await SnapshotAsync(db);
        await services.GetRequiredService<IOpenIddictScopeManager>().CreateAsync(new OpenIddictScopeDescriptor
            {Name="cloud.health.check",Resources={"wrong-resource"}});
        var count=await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync();using var output=new StringWriter();
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        db.ChangeTracker.Clear();Assert.Equal(count,await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
        foreach(var row in await SnapshotAsync(db))
        {
            Assert.Equal(before[row.Key].Permissions,row.Value.Permissions);
            Assert.Equal(before[row.Key].ConcurrencyToken,row.Value.ConcurrencyToken);
        }
        Assert.DoesNotContain("wrong-resource",output.ToString());
    }

    [PostgresFact]
    public async Task Existing_Operation_global_read_drift_is_not_silently_removed_or_accepted()
    {
        await using var fixture=await AuthQualityPostgresFixture.CreateAsync();await using var scope=fixture.Services.CreateAsyncScope();
        var services=scope.ServiceProvider;await PrepareAsync(services);var apps=services.GetRequiredService<IOpenIddictApplicationManager>();
        var application=(await apps.FindByClientIdAsync(FirstPartyClients.CloudOperationWeb))!;
        var descriptor=new OpenIddictApplicationDescriptor();await apps.PopulateAsync(descriptor,application);
        descriptor.Permissions.Add(Permissions.Prefixes.Scope+"cloud.resources.read");await apps.PopulateAsync(application,descriptor);await apps.UpdateAsync(application);
        var db=services.GetRequiredService<PandaAuthDbContext>();var before=await SnapshotAsync(db);using var output=new StringWriter();
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        db.ChangeTracker.Clear();Assert.Equal(8,await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
        foreach(var row in await SnapshotAsync(db))Assert.Equal(before[row.Key].ConcurrencyToken,row.Value.ConcurrencyToken);
    }

    [PostgresFact]
    public async Task A_late_client_write_failure_rolls_back_new_scopes_and_earlier_client_updates()
    {
        await using var fixture=await AuthQualityPostgresFixture.CreateAsync();await using var scope=fixture.Services.CreateAsyncScope();
        var services=scope.ServiceProvider;await PrepareAsync(services);var db=services.GetRequiredService<PandaAuthDbContext>();
        var before=await SnapshotAsync(db);
        var entity=db.Model.FindEntityType(typeof(OpenIddictEntityFrameworkCoreApplication))!;
        var table=entity.GetTableName()!;var column=entity.FindProperty(nameof(OpenIddictEntityFrameworkCoreApplication.ClientId))!.GetColumnName();
        using var quotes=new Npgsql.NpgsqlCommandBuilder();
        var sql=$"""
            create function cloud_control_test_reject() returns trigger language plpgsql as $body$
            begin
              if NEW.{quotes.QuoteIdentifier(column)}='cloud-operation-web' then raise exception 'fixture-write-refused'; end if;
              return NEW;
            end; $body$;
            create trigger cloud_control_test_reject before update on {quotes.QuoteIdentifier(table)}
            for each row execute function cloud_control_test_reject();
            """;
        await db.Database.ExecuteSqlRawAsync(sql);using var output=new StringWriter();
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        db.ChangeTracker.Clear();Assert.Equal(8,await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
        foreach(var row in await SnapshotAsync(db))
        {
            Assert.Equal(before[row.Key].Permissions,row.Value.Permissions);
            Assert.Equal(before[row.Key].ConcurrencyToken,row.Value.ConcurrencyToken);
        }
        Assert.DoesNotContain("fixture-write-refused",output.ToString());
    }

    [PostgresFact]
    public async Task Missing_existing_clients_and_machine_Web_grants_refuse_without_creating_replacements()
    {
        foreach(var mode in new[]{"missing-operation","missing-api","machine-grant","console-introspection","fleet-introspection"})
        {
            await using var fixture=await AuthQualityPostgresFixture.CreateAsync();await using var scope=fixture.Services.CreateAsyncScope();
            var services=scope.ServiceProvider;await PrepareAsync(services);var db=services.GetRequiredService<PandaAuthDbContext>();
            var apps=services.GetRequiredService<IOpenIddictApplicationManager>();
            var id=mode switch
            {
                "missing-api"=>FirstPartyClients.FleetApi,
                "console-introspection"=>FirstPartyClients.CloudConsoleWeb,
                "fleet-introspection"=>FirstPartyClients.FleetAdminWeb,
                _=>FirstPartyClients.CloudOperationWeb
            };
            var app=(await apps.FindByClientIdAsync(id))!;
            if(mode.StartsWith("missing",StringComparison.Ordinal))await apps.DeleteAsync(app);
            else
            {
                var descriptor=new OpenIddictApplicationDescriptor();await apps.PopulateAsync(descriptor,app);
                descriptor.Permissions.Add(mode=="machine-grant"?Permissions.GrantTypes.ClientCredentials:Permissions.Endpoints.Introspection);
                await apps.PopulateAsync(app,descriptor);await apps.UpdateAsync(app);
            }
            var before=await SnapshotAsync(db);using var output=new StringWriter();
            Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
            db.ChangeTracker.Clear();var after=await SnapshotAsync(db);Assert.Equal(before.Count,after.Count);
            Assert.Equal(8,await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
            foreach(var row in after)Assert.Equal(before[row.Key].ConcurrencyToken,row.Value.ConcurrencyToken);
        }
    }

    [PostgresFact]
    public async Task Pending_schema_refuses_without_migrating_or_creating_registration_rows()
    {
        await using var fixture=await AuthQualityPostgresFixture.CreateAsync(migrate:false);
        await using var scope=fixture.Services.CreateAsyncScope();var db=scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        using var output=new StringWriter();
        Assert.Equal(2,await CloudControlRegistrationCommand.RunAsync(["--register-cloud-control-only"],Config(db.Database.GetConnectionString()!),Environment(),output));
        await using var connection=new Npgsql.NpgsqlConnection(db.Database.GetConnectionString());await connection.OpenAsync();
        await using var query=new Npgsql.NpgsqlCommand("select count(*) from pg_tables where schemaname='public'",connection);
        Assert.Equal(0L,(long)(await query.ExecuteScalarAsync())!);
        Assert.DoesNotContain(db.Database.GetConnectionString()!,output.ToString());
    }

    private static async Task<Dictionary<string,OpenIddictEntityFrameworkCoreApplication>> SnapshotAsync(PandaAuthDbContext db) =>
        (await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().ToListAsync()).ToDictionary(row=>row.ClientId!);

    private const string OperatorScope = "platform.application.operator";

    internal static async Task PrepareAsync(IServiceProvider services, bool consoleCatalog = false)
    {
        var apps=services.GetRequiredService<IOpenIddictApplicationManager>();var scopes=services.GetRequiredService<IOpenIddictScopeManager>();
        if (consoleCatalog)
        {
            foreach (var name in CloudConfigScopes.All)
                await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name,
                    Resources = { CloudConfigScopes.Audience, CloudConfigScopes.IntrospectionClient } });
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = OperatorScope,
                Resources = { FirstPartyClients.OasisAdminOperatorIntrospector } });
        }
        foreach(var name in PandaAuthScopes.FleetAll)
            await scopes.CreateAsync(new OpenIddictScopeDescriptor {Name=name,Resources={PandaAuthScopes.FleetApi}});
        await apps.CreateAsync(new OpenIddictApplicationDescriptor {ClientId=FirstPartyClients.FleetApi,ClientType=ClientTypes.Confidential,
            ClientSecret="api-fixture-secret",Permissions={Permissions.Endpoints.Introspection}});
        foreach(var client in new[]{FirstPartyClients.CloudConsoleWeb,FirstPartyClients.FleetAdminWeb,FirstPartyClients.CloudOperationWeb,FirstPartyClients.MeWeb})
        {
            var descriptor=new OpenIddictApplicationDescriptor {ClientId=client,ClientType=ClientTypes.Confidential,
                ClientSecret="existing-fixture-secret",ConsentType=ConsentTypes.Implicit,
                RedirectUris={client==FirstPartyClients.MeWeb?new Uri("https://fixture.invalid/"+client+"/callback"):CloudControlProtocolTests.Callback(client)},
                PostLogoutRedirectUris={client==FirstPartyClients.MeWeb?new Uri("https://fixture.invalid/"+client+"/logout"):CloudControlProtocolTests.LogoutCallback(client)},
                Permissions={Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,Permissions.Endpoints.EndSession,Permissions.Endpoints.Revocation,
                    Permissions.GrantTypes.AuthorizationCode,Permissions.GrantTypes.RefreshToken,Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Profile,Permissions.Prefixes.Scope+Scopes.OfflineAccess},
                Requirements={Requirements.Features.ProofKeyForCodeExchange}};
            if(client==FirstPartyClients.FleetAdminWeb)
                foreach(var name in PandaAuthScopes.FleetAll)descriptor.Permissions.Add(Permissions.Prefixes.Scope+name);
            if(client is FirstPartyClients.CloudConsoleWeb or FirstPartyClients.FleetAdminWeb)
                descriptor.Permissions.Add(Permissions.Scopes.Roles);
            if (consoleCatalog && client == FirstPartyClients.CloudConsoleWeb)
            {
                descriptor.Permissions.Add(Permissions.Scopes.Email);
                foreach (var name in CloudConfigScopes.All.Append(OperatorScope))
                    descriptor.Permissions.Add(Permissions.Prefixes.Scope + name);
            }
            if(client==FirstPartyClients.CloudOperationWeb)
                descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
            await apps.CreateAsync(descriptor);
        }
    }
}
