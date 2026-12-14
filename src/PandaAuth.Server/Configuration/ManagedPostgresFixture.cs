using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;

namespace PandaAuth.Server.Configuration;

internal static class ManagedPostgresFixture
{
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
