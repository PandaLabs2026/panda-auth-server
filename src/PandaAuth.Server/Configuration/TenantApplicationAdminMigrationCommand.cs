using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Server.Configuration;

internal static class TenantApplicationAdminMigrationCommand
{
    public const string Argument = "--migrate-tenant-application-admin-only";
    private const string Capability = "tenant-application-admin-only-v1";
    private const string Predecessor = "20261129155727_AddTenantTotpPolicy";
    private const string Target = "20261202161740_AddTenantApplicationAdminOperations";

    public static bool IsRequested(string[] arguments) => arguments.Any(value =>
        value.StartsWith("--migrate-tenant-application-admin", StringComparison.Ordinal));

    public static async Task<int> RunAsync(
        string[] arguments, IConfiguration configuration, IHostEnvironment environment, TextWriter output)
    {
        if (arguments is not [Argument] || !environment.IsProduction())
            return Reject(output, "command_invalid");

        try
        {
            if (!configuration.GetValue<bool>("Auth:TenantApplicationAdminMigration:Enabled"))
                return Reject(output, "tenant_application_admin_migration_closed");

            var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
            if (!report.Valid)
            {
                OperationalCommand.Write(output, report);
                return 2;
            }

            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (!Uri.TryCreate(configuration["Auth:Issuer"], UriKind.Absolute, out var issuer)
                || issuer.AbsoluteUri != "https://t0000-auth.pandacloud.cc/"
                || connection.Host != "pandalabs-postgres"
                || connection.Port != 5432
                || connection.Database != "panda_auth_t0000"
                || connection.Username != "panda_auth_t0000_migrator")
                return Reject(output, "tenant_application_admin_migration_target_invalid");

            connection.SearchPath = "public";
            var options = new DbContextOptionsBuilder<PandaAuthDbContext>()
                .UseNpgsql(connection.ConnectionString).UseOpenIddict().Options;
            await using var db = new PandaAuthDbContext(options);
            var applied = await ApplyAsync(db);
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = Capability, Migration = Target, Applied = applied });
            return 0;
        }
        catch (Exception)
        {
            return Reject(output, "tenant_application_admin_migration_failed");
        }
    }

    internal static async Task<bool> ApplyAsync(PandaAuthDbContext db)
    {
        // Hold the same lease as the regular migrator throughout preflight, DDL and verification.
        await using var lease = await DatabaseLease.AcquireAsync(db.Database.GetConnectionString()!);
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var reviewed = db.Database.GetMigrations().ToArray();
        var targetIndex = Array.IndexOf(reviewed, Target);
        if (targetIndex < 1 || reviewed[targetIndex - 1] != Predecessor)
            throw new InvalidOperationException("unreviewed_migration_model");
        var targetHistory = reviewed[..(targetIndex + 1)];

        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        var replay = applied.Length >= targetHistory.Length && applied.Length <= reviewed.Length &&
            applied.SequenceEqual(reviewed[..applied.Length], StringComparer.Ordinal);
        if (!replay && !applied.SequenceEqual(targetHistory[..^1], StringComparer.Ordinal))
            throw new InvalidOperationException("unexpected_migration_history");

        if (!await db.Database.SqlQueryRaw<bool>("""
            SELECT count(*) = 3 AS "Value"
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'signing_keys'
                AND column_name IN ('SigningStartsAt', 'SigningEndsAt', 'VerifyUntil')
                AND data_type = 'timestamp with time zone'
            """).SingleAsync())
            throw new InvalidOperationException("online_signing_schema_mismatch");

        if (replay)
        {
            await VerifyOperationTableAsync(db);
            await transaction.CommitAsync();
            return false;
        }

        if (await db.Database.SqlQueryRaw<bool>("""
            SELECT to_regclass('public.panda_tenant_application_admin_operations') IS NOT NULL AS "Value"
            """).SingleAsync())
            throw new InvalidOperationException("unexpected_operation_table");

        var originalRegistrations = await ReadRegistrationFingerprintAsync(db);
        var script = db.GetService<IMigrator>()
            .GenerateScript(Predecessor, Target, MigrationsSqlGenerationOptions.NoTransactions);
#pragma warning disable EF1002 // Script is generated by EF for the two pinned migration IDs.
        await db.Database.ExecuteSqlRawAsync(script);
#pragma warning restore EF1002
        await VerifyOperationTableAsync(db);
        if (!(await db.Database.GetAppliedMigrationsAsync()).SequenceEqual(targetHistory, StringComparer.Ordinal)
            || originalRegistrations != await ReadRegistrationFingerprintAsync(db))
            throw new InvalidOperationException("migration_postcheck_failed");

        await transaction.CommitAsync();
        return true;
    }

    private static async Task VerifyOperationTableAsync(PandaAuthDbContext db)
    {
        if (!await db.Database.SqlQueryRaw<bool>("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_index
                WHERE indrelid = to_regclass('public.panda_tenant_application_admin_operations')
                  AND indexrelid = to_regclass('public."IX_panda_tenant_application_admin_operations_Tenant_InstanceKe~"')
                  AND indisvalid AND indisready AND indisunique
            ) AND (
                SELECT count(*) = 3
                FROM pg_constraint
                WHERE conrelid = to_regclass('public.panda_tenant_application_admin_operations')
                  AND convalidated
                  AND conname IN ('PK_panda_tenant_application_admin_operations',
                    'CK_application_admin_qualification', 'CK_application_admin_revision')
            ) AS "Value"
            """).SingleAsync())
            throw new InvalidOperationException("operation_table_schema_mismatch");
    }

    private static Task<string> ReadRegistrationFingerprintAsync(PandaAuthDbContext db) =>
        db.Database.SqlQueryRaw<string>("""
            SELECT md5(jsonb_build_array(
                (SELECT jsonb_agg(jsonb_build_array("Id", "ClientId", "ClientType", "Permissions") ORDER BY "Id")
                    FROM public."OpenIddictApplications"),
                (SELECT jsonb_agg(jsonb_build_array("Id", "Name", "Resources") ORDER BY "Id")
                    FROM public."OpenIddictScopes"))::text) AS "Value"
            """).SingleAsync();

    private static int Reject(TextWriter output, string error)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new("Migration", error)]));
        return 2;
    }
}
