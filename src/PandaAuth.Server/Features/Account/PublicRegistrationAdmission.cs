using PandaAuth.Server.Domain;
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
        IConfiguration? configuration)
    {
        if (!user.IsPublicSelfRegistered)
            return true;
        var designatedClient = configuration?[ClientIdKey];
        return !string.IsNullOrWhiteSpace(designatedClient) && requestedClient == designatedClient &&
            scopes.SequenceEqual([Scopes.OpenId]);
    }
}
