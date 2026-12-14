using Npgsql;

namespace PandaAuth.Server.Configuration;

internal static class PandyRegistrationTarget
{
    internal static bool Matches(NpgsqlConnectionStringBuilder connection, IHostEnvironment environment)
    {
        if (!string.IsNullOrEmpty(connection.Options) || !string.IsNullOrEmpty(connection.SearchPath))
            return false;

        return environment.IsDevelopment()
            ? (connection is { Host: "127.0.0.1", Port: 43823 } ||
                ManagedPostgresFixture.IsManagedFixture(connection)) && connection.Database is { } database
                && database.StartsWith("panda_auth_quality_", StringComparison.Ordinal)
            : environment.IsProduction() && connection is
                { Host: "pandalabs-postgres", Port: 5432, Database: "panda_auth_t0000", Username: "panda_auth_t0000_migrator" };
    }
}
