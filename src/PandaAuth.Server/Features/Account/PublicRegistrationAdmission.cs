using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Account;

internal static class PublicRegistrationAdmission
{
    internal const string ClientIdKey = "Auth:PublicRegistrationPilotClientId";

    internal static void Validate(IConfiguration configuration, IWebHostEnvironment environment)
    {
        var client = configuration[ClientIdKey];
        if (!configuration.GetValue<bool>(PublicRegistrationController.ConfigurationKey) && client is null)
            return;
        if (string.IsNullOrWhiteSpace(client) || client != client.Trim() || !environment.IsDevelopment() ||
            !Uri.TryCreate(configuration["Auth:Issuer"], UriKind.Absolute, out var issuer) || !issuer.IsLoopback)
            throw new InvalidOperationException("The public registration pilot requires Development, a loopback issuer and a designated client.");
    }

    internal static bool Allows(PandaUser user, string? requestedClient, IEnumerable<string> scopes,
        IConfiguration configuration)
    {
        var designatedClient = configuration[ClientIdKey];
        // This classification is for the isolated fixture only. Historical Email registrations
        // must be distinguished before this policy is considered for an established issuer.
        if (designatedClient is null || user.RegisterChannel != RegisterChannel.Email)
            return true;
        return requestedClient == designatedClient && scopes.SequenceEqual([Scopes.OpenId]);
    }
}
