using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Server.Configuration;

internal static class SessionMfaMigrationCommand
{
    internal const string Argument = "--migrate-session-mfa-only";
    internal const string Migration = "20261220145911_RecordSessionMfaEvent";
    internal const string Predecessor = "20261214032517_TrackSharedBrowserSessions";
    private const string PredecessorHistorySha256 = "164d55617b9094f1f0dff3935b52ddb3b8360e34b30c664e3c27e05ba082adb3";

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith("--migrate-session-mfa", StringComparison.Ordinal));

    internal static async Task<int> RunAsync(
        string[] args, IConfiguration configuration, IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument] || !environment.IsProduction()
            || configuration["Auth:Issuer"] != "https://auth.pandacloud.cc/"
            || !string.Equals(configuration["Auth:Seed:Enabled"], "false", StringComparison.OrdinalIgnoreCase))
        {
            OperationalCommand.Write(output, new { Schema = 1, Valid = false, Error = "session_mfa_command_invalid" });
            return 2;
        }

        try
        {
            var connection = configuration.GetConnectionString("Migration") ?? throw new InvalidOperationException();
            await ApplyAsync(connection, "panda_auth", 18748, "panda_auth_fleet_migrator");
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Migration, DatabaseOid = 18748 });
            return 0;
        }
        catch
        {
            // Keep connection strings, SQL diagnostics and provider configuration out of release receipts.
            OperationalCommand.Write(output, new { Schema = 1, Valid = false, Error = "session_mfa_migration_not_verified" });
            return 2;
        }
    }

    internal static async Task ApplyAsync(string connectionString, string database, long oid, string owner)
    {
        var settings = new NpgsqlConnectionStringBuilder(connectionString)
        {
            Options = "-c lock_timeout=5000 -c statement_timeout=15000 -c search_path=public",
            Timeout = 5,
            CommandTimeout = 20,
            Pooling = false
        };
        if (settings.Database != database || settings.Username != owner)
            throw new InvalidOperationException("session_mfa_database_binding");

        await using var lease = await DatabaseLease.AcquireAsync(settings.ConnectionString, TimeSpan.FromSeconds(5));
        await using var connection = new NpgsqlConnection(settings.ConnectionString);
        await connection.OpenAsync();
        await using (var target = connection.CreateCommand())
        {
            target.CommandText = """
                SELECT oid::bigint, current_database(), current_user, pg_get_userbyid(datdba),
                       pg_is_in_recovery(), current_setting('server_version_num')::int / 10000
                FROM pg_database WHERE datname = current_database()
                """;
            await using var row = await target.ExecuteReaderAsync();
            if (!await row.ReadAsync() || row.GetInt64(0) != oid || row.GetString(1) != database
                || row.GetString(2) != owner || row.GetString(3) != owner || row.GetBoolean(4) || row.GetInt32(5) != 19)
                throw new InvalidOperationException("session_mfa_database_binding");
        }

        var options = new DbContextOptionsBuilder<PandaAuthDbContext>();
        options.UseNpgsql(connection);
        options.UseOpenIddict();
        await using var db = new PandaAuthDbContext(options.Options);
        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        var expected = applied.Append(Migration).ToArray();
        if (applied.Length != 36 || applied[^1] != Predecessor
            || !Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(applied)))
                .Equals(PredecessorHistorySha256, StringComparison.Ordinal)
            || !db.Database.GetMigrations().Take(expected.Length).SequenceEqual(expected))
            throw new InvalidOperationException("session_mfa_predecessor_mismatch");

        await db.GetService<IMigrator>().MigrateAsync(Migration);
        if (!(await db.Database.GetAppliedMigrationsAsync()).SequenceEqual(expected))
            throw new InvalidOperationException("session_mfa_result_unverified");
    }
}
