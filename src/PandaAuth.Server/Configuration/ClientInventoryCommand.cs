using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class ClientInventoryCommand
{
    internal const string Name = "--audit-account-clients";

    internal static async Task<int> RunAsync(string? connectionString, TextWriter output)
    {
        if (string.IsNullOrWhiteSpace(connectionString)) return 1;
        try
        {
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            await using var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, transaction);
            await readOnly.ExecuteNonQueryAsync();
            await using var query = new NpgsqlCommand("""
                SELECT a."ClientId", a."RedirectUris", a."PostLogoutRedirectUris",
                       count(*) FILTER (WHERE t."Type" IN ($1, $4)),
                       count(*) FILTER (WHERE t."Type" = $2)
                FROM public."OpenIddictApplications" a
                LEFT JOIN public."OpenIddictTokens" t ON t."ApplicationId" = a."Id"
                    AND t."Status" = $3 AND (t."ExpirationDate" IS NULL OR t."ExpirationDate" > CURRENT_TIMESTAMP)
                GROUP BY a."Id"
                ORDER BY a."ClientId" COLLATE "C"
                """, connection, transaction);
            query.Parameters.AddWithValue(TokenTypeHints.RefreshToken);
            query.Parameters.AddWithValue(TokenTypeIdentifiers.Private.AuthorizationCode);
            query.Parameters.AddWithValue(Statuses.Valid);
            query.Parameters.AddWithValue(TokenTypeIdentifiers.RefreshToken);
            await using var reader = await query.ExecuteReaderAsync();
            var clients = new List<object>();
            while (await reader.ReadAsync())
            {
                clients.Add(new
                {
                    clientId = reader.GetString(0),
                    login = Callbacks(reader, 1),
                    logout = Callbacks(reader, 2),
                    refreshTokens = reader.GetInt64(3),
                    authorizationCodes = reader.GetInt64(4)
                });
            }
            await output.WriteLineAsync(JsonSerializer.Serialize(new
            {
                issuer = ApplicationGrantAuditCommand.Issuer, clients
            }));
            return 0;
        }
        catch (Exception ex) when (ex is NpgsqlException or ArgumentException or TimeoutException
            or JsonException or FormatException or InvalidCastException or InvalidDataException)
        {
            return 1;
        }
    }

    private static object[] Callbacks(NpgsqlDataReader reader, int index)
    {
        if (reader.IsDBNull(index)) return [];
        var urls = JsonSerializer.Deserialize<string[]>(reader.GetString(index)) ?? throw new InvalidDataException();
        return urls.Select(value =>
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) throw new InvalidDataException();
            var path = Uri.UnescapeDataString(uri.AbsolutePath).TrimEnd('/') + "/";
            var target = uri.IdnHost switch
            {
                "account.pandacloud.cc" => "account",
                "auth.pandacloud.cc" when path.StartsWith("/public/me/", StringComparison.OrdinalIgnoreCase) => "public-me",
                "auth.pandacloud.cc" when path.StartsWith("/me/", StringComparison.OrdinalIgnoreCase) => "me",
                "auth.pandacloud.cc" when path.StartsWith("/admin/", StringComparison.OrdinalIgnoreCase) => "admin",
                _ => "other"
            };
            return new { target, sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value))) };
        }).ToArray();
    }
}
