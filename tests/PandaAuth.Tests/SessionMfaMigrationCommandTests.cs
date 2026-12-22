using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;

namespace PandaAuth.Tests;

public class SessionMfaMigrationCommandTests
{
    [PostgresFact]
    public async Task DedicatedCommandRejectsWrongTargetAndHistoryAndAppliesOnlyReviewedMigration()
    {
        var settings = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES"));
        PostgresTestBoundary.ValidateEndpoint(settings, PostgresTestBoundary.SharedMode);
        Assert.Equal("postgres", settings.Database);
        const string prefix = "panda_protocol_test_";
        var database = prefix + Guid.NewGuid().ToString("N");
        await using (var admin = new NpgsqlConnection(settings.ConnectionString))
        {
            await admin.OpenAsync();
            await using var create = new NpgsqlCommand($"CREATE DATABASE \"{database}\"", admin);
            await create.ExecuteNonQueryAsync();
        }

        settings.Database = database;
        try
        {
            var options = new DbContextOptionsBuilder<PandaAuthDbContext>();
            options.UseNpgsql(settings.ConnectionString);
            options.UseOpenIddict();
            await using var db = new PandaAuthDbContext(options.Options);
            await db.GetService<IMigrator>().MigrateAsync(SessionMfaMigrationCommand.Predecessor);
            var baseline = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
            var oid = await db.Database.SqlQuery<long>(
                $"SELECT oid::bigint AS \"Value\" FROM pg_database WHERE datname = current_database()").SingleAsync();

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SessionMfaMigrationCommand.ApplyAsync(settings.ConnectionString, database, oid + 1, settings.Username!));
            Assert.Equal("session_mfa_database_binding", error.Message);

            const string unexpected = "20261219000000_Unexpected";
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT INTO \"__EFMigrationsHistory\" (\"MigrationId\", \"ProductVersion\") VALUES ({unexpected}, '10.0.0')");
            error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SessionMfaMigrationCommand.ApplyAsync(settings.ConnectionString, database, oid, settings.Username!));
            Assert.Equal("session_mfa_predecessor_mismatch", error.Message);
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"DELETE FROM \"__EFMigrationsHistory\" WHERE \"MigrationId\" = {unexpected}");
            Assert.Equal(baseline, await db.Database.GetAppliedMigrationsAsync());

            await SessionMfaMigrationCommand.ApplyAsync(settings.ConnectionString, database, oid, settings.Username!);
            var expected = baseline.Append(SessionMfaMigrationCommand.Migration).ToArray();
            Assert.Equal(expected, await db.Database.GetAppliedMigrationsAsync());
            var columns = await db.Database.SqlQuery<string>($"""
                SELECT column_name || ':' || data_type AS "Value" FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'panda_account_browser_sessions'
                  AND column_name IN ('MfaEventVersion', 'MfaMethod', 'MfaVerifiedAt') AND is_nullable = 'YES'
                ORDER BY column_name
                """).ToListAsync();
            Assert.Equal(new[] { "MfaEventVersion:bigint", "MfaMethod:text", "MfaVerifiedAt:bigint" }, columns);
            error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SessionMfaMigrationCommand.ApplyAsync(settings.ConnectionString, database, oid, settings.Username!));
            Assert.Equal("session_mfa_predecessor_mismatch", error.Message);
            Assert.Equal(expected, await db.Database.GetAppliedMigrationsAsync());
        }
        finally
        {
            await PostgresTestBoundary.DropOwnedDatabaseAsync(settings.ConnectionString, prefix);
        }
    }
}
