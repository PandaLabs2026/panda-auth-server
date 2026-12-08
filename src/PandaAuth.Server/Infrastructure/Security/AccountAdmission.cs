using System.Text.Json;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class AccountAdmission(IOpenIddictApplicationManager applications)
{
    internal const string AudienceProperty = "panda_account_audience";

    internal static bool Allows(AccountAudience account, AccountAudience? client) =>
        account is AccountAudience.Platform or AccountAudience.Public && account == client;

    internal async Task<bool> AllowsAsync(PandaUser account, string? clientId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(clientId))
            return false;

        var client = await applications.FindByClientIdAsync(clientId, cancellationToken);
        if (client is null)
            return false;

        var properties = await applications.GetPropertiesAsync(client, cancellationToken);
        if (!properties.TryGetValue(AudienceProperty, out var audience))
            return Allows(account.Audience, AccountAudience.Platform);

        return audience.ValueKind == JsonValueKind.String && Allows(account.Audience, audience.GetString() switch
        {
            "platform" => AccountAudience.Platform,
            "public" => AccountAudience.Public,
            _ => null
        });
    }
}
