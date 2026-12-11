using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Configuration;

internal static class EmailLoginReadinessCommand
{
    internal const string Name = "--audit-email-login-readiness";

    internal static async Task<int> RunAsync(string? connectionString, TextWriter output,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            await output.WriteLineAsync("email-login-audit-connection-required");
            return 1;
        }

        var records = new List<Account>();
        try
        {
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(cancellationToken);
            await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
            await using var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, transaction);
            await readOnly.ExecuteNonQueryAsync(cancellationToken);
            await using var query = new NpgsqlCommand("""
                SELECT "Status", "Audience", "Email", "NormalizedEmail", "EmailConfirmed", "NormalizedUserName"
                FROM panda_users
                """, connection, transaction);
            await using var rows = await query.ExecuteReaderAsync(cancellationToken);
            while (await rows.ReadAsync(cancellationToken))
            {
                records.Add(new Account((UserStatus)rows.GetInt32(0), (AccountAudience)rows.GetInt32(1),
                    rows.IsDBNull(2) ? null : rows.GetString(2), rows.IsDBNull(3) ? null : rows.GetString(3),
                    rows.GetBoolean(4), rows.IsDBNull(5) ? null : rows.GetString(5)));
            }
        }
        catch (Exception exception) when (exception is NpgsqlException or ArgumentException or TimeoutException)
        {
            await output.WriteLineAsync("email-login-audit-failed");
            return 1;
        }

        var active = records.Where(account => account.Status == UserStatus.Active).ToArray();
        var reservedEmails = records.Where(account => account.ExpectedEmail is not null)
            .ToLookup(account => account.ExpectedEmail, StringComparer.Ordinal);
        var usernames = records.Where(account => account.NormalizedUsername is not null)
            .ToLookup(account => account.NormalizedUsername, StringComparer.Ordinal);
        var emailValidation = new EmailAddressAttribute();
        await output.WriteLineAsync(JsonSerializer.Serialize(new
        {
            activeAccounts = active.Length,
            activePublicAccounts = active.Count(account => account.Audience == AccountAudience.Public),
            activePlatformAccounts = active.Count(account => account.Audience == AccountAudience.Platform),
            missingEmail = active.Count(account => account.ExpectedEmail is null),
            unverifiedEmail = active.Count(account => account.ExpectedEmail is not null && !account.EmailConfirmed),
            invalidEmail = active.Count(account => account.ExpectedEmail is not null &&
                (account.Email!.Trim().Length > 256 || !emailValidation.IsValid(account.Email.Trim()))),
            normalizationMismatches = active.Count(account => account.ExpectedEmail != account.StoredNormalizedEmail),
            normalizationConflicts = active.Count(account => account.ExpectedEmail is not null &&
                reservedEmails[account.ExpectedEmail].Skip(1).Any()),
            emailMatchesAnotherUsername = active.Count(account => account.ExpectedEmail is not null &&
                usernames[account.ExpectedEmail].Any(owner => !ReferenceEquals(owner, account))),
        }));
        return 0;
    }

    private sealed record Account(UserStatus Status, AccountAudience Audience, string? Email,
        string? StoredNormalizedEmail, bool EmailConfirmed, string? NormalizedUsername)
    {
        internal string? ExpectedEmail { get; } = string.IsNullOrWhiteSpace(Email)
            ? null
            : UserService.Normalize(Email.Trim());
    }
}
