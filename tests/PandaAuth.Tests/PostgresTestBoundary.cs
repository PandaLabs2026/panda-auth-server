using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;

namespace PandaAuth.Tests;

internal static class PostgresTestBoundary
{
    internal static async Task DropOwnedDatabaseAsync(string connectionString, string prefix)
    {
        var endpoint = new NpgsqlConnectionStringBuilder(connectionString);
        ValidateEndpoint(endpoint, SharedMode);
        var database = endpoint.Database;
        if (!Regex.IsMatch(database ?? "", "^" + Regex.Escape(prefix) + "[0-9a-f]{32}$", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("Refusing cleanup outside the task-owned database namespace.");
        NpgsqlConnection.ClearPool(new NpgsqlConnection(connectionString));
        endpoint.Database = "postgres";
        await using var admin = new NpgsqlConnection(endpoint.ConnectionString);
        await admin.OpenAsync();
        await using var ownership = new NpgsqlCommand("SELECT pg_get_userbyid(datdba) = current_user FROM pg_database WHERE datname = $1", admin);
        ownership.Parameters.AddWithValue(database!);
        if (await ownership.ExecuteScalarAsync() is not true)
            throw new InvalidOperationException("Task role must own the database being removed.");
        // Terminate only this role's clients. Ordinary DROP handles autovacuum itself;
        // FORCE can perform privilege checks on a concurrent administrator-owned backend.
        await using var clients = new NpgsqlCommand("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND usename = current_user AND backend_type = 'client backend'", admin);
        clients.Parameters.AddWithValue(database!);
        await clients.ExecuteNonQueryAsync();
        await using var drop = new NpgsqlCommand($"DROP DATABASE \"{database}\"", admin);
        await drop.ExecuteNonQueryAsync();
    }

    internal static bool SharedMode => Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_SHARED_POSTGRES") == "1";

    internal static void ValidateEndpoint(NpgsqlConnectionStringBuilder connection, bool shared)
    {
        if (!shared && IsManagedFixture(connection)) return;
        var disposable = connection.Port == 43823;
        var approvedShared = shared && connection.Port == 5432 && connection.Username is not null &&
            Regex.IsMatch(connection.Username, "^panda_auth_quality_runner_[0-9a-f]{16}$", RegexOptions.CultureInvariant);
        if (connection.Host != "127.0.0.1" || (!disposable && !approvedShared))
            throw new InvalidOperationException("PostgreSQL tests require an isolated loopback endpoint or explicitly approved shared mode with a task-owned test role.");
    }

    // Only the current pandalabs-test isolated cluster. Never accept arbitrary socket paths.
    internal static bool IsManagedFixture(NpgsqlConnectionStringBuilder connection)
    {
        var run = Environment.GetEnvironmentVariable("PANDALABS_TEST_RUN");
        var socket = connection.Host;
        if (!OperatingSystem.IsLinux() || connection.Username != "fixture" || connection.Port != 5432 ||
            !Regex.IsMatch(run ?? "", @"\Arun-[a-f0-9]{16}\z") || socket is null ||
            !Path.IsPathFullyQualified(socket) || Path.GetFullPath(socket) != socket ||
            socket != Environment.GetEnvironmentVariable("PGHOST") ||
            socket != Environment.GetEnvironmentVariable("TMPDIR") ||
            !socket.EndsWith($"/{run}/resources", StringComparison.Ordinal)) return false;

        var root = Directory.GetParent(socket)!;
        if (root.LinkTarget is not null || new DirectoryInfo(socket).LinkTarget is not null ||
            File.GetUnixFileMode(root.FullName) != (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute) ||
            File.ReadAllText(Path.Combine(socket, ".owner")) != run ||
            !File.Exists(Path.Combine(socket, ".s.PGSQL.5432"))) return false;
        using var manifest = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root.FullName, "resource-manifest.json")));
        var record = manifest.RootElement;
        return record.GetProperty("run").GetString() == run &&
            record.GetProperty("repo").GetString() == "panda-auth-server" &&
            record.GetProperty("postgres").GetString() == "isolated" &&
            record.GetProperty("status").GetString() == "running";
    }
}
