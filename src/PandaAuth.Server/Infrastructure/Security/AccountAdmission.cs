using System.Text.Json;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class AccountAdmission(IOpenIddictApplicationManager applications, IConfiguration configuration)
{
    internal const string RegistrationProperty = "panda_public_registration";
    internal const string AudienceProperty = "panda_account_audience";

    internal static bool Allows(AccountAudience account, AccountAudience? client) =>
        account is AccountAudience.Platform or AccountAudience.Public && account == client;

    internal async Task<bool> AllowsAsync(PandaUser account, string? clientId, CancellationToken cancellationToken) =>
        Allows(account.Audience, await ResolveAsync(clientId, cancellationToken));

    internal async Task<bool> AllowsRegistrationAsync(string clientId, CancellationToken cancellationToken)
    {
        var allowlist = configuration["Auth:PublicRegistration:ClientAllowlist"];
        if (allowlist is not null &&
            !allowlist.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Contains(clientId, StringComparer.Ordinal))
            return false;

        var client = await applications.FindByClientIdAsync(clientId, cancellationToken);
        if (client is null)
            return false;

        var properties = await applications.GetPropertiesAsync(client, cancellationToken);
        return properties.TryGetValue(RegistrationProperty, out var registration) &&
               registration.ValueKind == JsonValueKind.True;
    }

    internal async Task<AccountAudience?> ResolveAsync(string? clientId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(clientId))
            return null;

        var client = await applications.FindByClientIdAsync(clientId, cancellationToken);
        if (client is null)
            return null;

        var properties = await applications.GetPropertiesAsync(client, cancellationToken);
        if (!properties.TryGetValue(AudienceProperty, out var audience))
            return AccountAudience.Platform;

        return audience.ValueKind == JsonValueKind.String ? audience.GetString() switch
        {
            "platform" => AccountAudience.Platform,
            "public" => AccountAudience.Public,
            _ => null
        } : null;
    }
}
