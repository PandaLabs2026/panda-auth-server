using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminMigrationTests
{
    private const string Before = "20261129155727_AddTenantTotpPolicy";
    private const string Target = "20261202161740_AddTenantApplicationAdminOperations";

    [Fact]
    public async Task Closed_command_rejects_before_attempting_a_connection()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Migration"] = "Host=unreachable-fixture;Database=fixture",
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Production,
            DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        var result = await TenantApplicationAdminMigrationCommand.RunAsync(
            [TenantApplicationAdminMigrationCommand.Argument], config, environment, output);
        Assert.Equal(2, result);
        Assert.Contains("tenant_application_admin_migration_closed", output.ToString());
        Assert.DoesNotContain("unreachable-fixture", output.ToString());
    }

    [PostgresFact]
    public async Task Applies_only_the_additive_migration_and_preserves_machine_registration_on_replay()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync(Before);
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = "fixture-migration-caller",
            ClientType = ClientTypes.Confidential,
            ClientSecret = "test-only-application-admin-migration-fixture",
            Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, "scp:fixture.read" },
        });
        await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = "fixture.read", Resources = { "fixture-resource" } });

        var before = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        Assert.True(await TenantApplicationAdminMigrationCommand.ApplyAsync(db));
        Assert.False(await TenantApplicationAdminMigrationCommand.ApplyAsync(db));
        Assert.Equal(before.Append(Target), await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(0L, await db.Database.SqlQueryRaw<long>(
            "SELECT count(*) AS \"Value\" FROM public.panda_tenant_application_admin_operations").SingleAsync());
        var caller = (await applications.FindByClientIdAsync("fixture-migration-caller"))!;
        Assert.True(await applications.ValidateClientSecretAsync(caller, "test-only-application-admin-migration-fixture"));
        Assert.Equal(
            new[] { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, "scp:fixture.read" }.Order(),
            (await applications.GetPermissionsAsync(caller)).Order());
        var registration = (await scopes.FindByNameAsync("fixture.read"))!;
        Assert.Equal("fixture-resource", Assert.Single(await scopes.GetResourcesAsync(registration)));
        await db.Database.MigrateAsync();
        var laterHistory = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        Assert.True(laterHistory.Length > before.Length + 1);
        Assert.False(await TenantApplicationAdminMigrationCommand.ApplyAsync(db));
        Assert.Equal(laterHistory, await db.Database.GetAppliedMigrationsAsync());
    }

    [PostgresFact]
    public async Task Rejects_an_incomplete_history_before_ddl()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync(Before);
        await db.Database.ExecuteSqlRawAsync("""
            DELETE FROM public."__EFMigrationsHistory"
            WHERE "MigrationId" = '20261025074425_OnlineSigningKeyLifecycle'
            """);

        await Assert.ThrowsAsync<InvalidOperationException>(() => TenantApplicationAdminMigrationCommand.ApplyAsync(db));
        Assert.False(await OperationTableExists(db));
        Assert.DoesNotContain(Target, await db.Database.GetAppliedMigrationsAsync());
    }

    [PostgresFact]
    public async Task Ddl_failure_rolls_back_the_new_table_and_history_entry()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync(Before);
        await db.Database.ExecuteSqlRawAsync("""
            CREATE TABLE public.migration_collision (id integer);
            CREATE INDEX "IX_panda_tenant_application_admin_operations_Tenant_InstanceKe~"
                ON public.migration_collision (id);
            """);

        await Assert.ThrowsAsync<Npgsql.PostgresException>(() => TenantApplicationAdminMigrationCommand.ApplyAsync(db));
        Assert.False(await OperationTableExists(db));
        Assert.DoesNotContain(Target, await db.Database.GetAppliedMigrationsAsync());
    }

    private static Task<bool> OperationTableExists(PandaAuthDbContext db) =>
        db.Database.SqlQueryRaw<bool>(
            "SELECT to_regclass('public.panda_tenant_application_admin_operations') IS NOT NULL AS \"Value\"").SingleAsync();
}
