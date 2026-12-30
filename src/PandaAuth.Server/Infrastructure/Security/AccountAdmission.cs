using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class AccountAdmission(IOpenIddictApplicationManager applications, IConfiguration? configuration = null, ApplicationGrantValidation? grants = null)
{
    internal const string RegistrationProperty = "panda_public_registration";
    internal const string UnifiedConfigurationKey = "Auth:UnifiedAccountAdmission:Enabled";
    internal const string PublicLoginContextClaim = "panda_public_login";
    internal const string PlatformAccessVersionClaim = "panda_platform_access_version";
    internal const string AudienceProperty = "panda_account_audience";

    internal static bool IsUnified(IConfiguration? configuration) =>
        configuration?.GetValue<bool>(UnifiedConfigurationKey) == true;

    internal static bool Allows(AccountAudience account, AccountAudience? client, bool unified = false) =>
        (account is AccountAudience.Platform or AccountAudience.Public && account == client) ||
        (unified && account == AccountAudience.Platform && client == AccountAudience.Public);

    internal static bool Allows(PandaUser account, AccountAudience? client, IConfiguration? configuration) =>
        Allows(account.Audience, client, IsUnified(configuration) || account.PlatformAccessVersion > 0);

    internal bool Allows(PandaUser account, AccountAudience? client) => Allows(account, client, configuration);

    internal static Claim PlatformVersionClaim(PandaUser account) =>
        new(PlatformAccessVersionClaim, account.PlatformAccessVersion.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64);

    internal static bool MatchesPlatformVersion(PandaUser account, ClaimsPrincipal? principal)
    {
        var values = principal?.FindAll(PlatformAccessVersionClaim).ToArray() ?? [];
        return values.Length == 0 ? account.PlatformAccessVersion == 0
            : values.Length == 1 && values[0].Value == account.PlatformAccessVersion.ToString(CultureInfo.InvariantCulture);
    }

    internal bool UsesPublicSso(ClaimsPrincipal principal) =>
        principal.GetPresenters() is [var client] && PublicSso.Includes(configuration, client);

    internal async Task<bool> AllowsTokenAsync(PandaUser account, ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        if (UsesPublicSso(principal) && (!account.EmailConfirmed || account.EmailActivationPending ||
            !AccountEmailLogin.ValidAddress(account.Email, account.NormalizedEmail) ||
            !principal.HasClaim(PublicLoginContextClaim, "true") || principal.HasClaim(c => c.Type == PlatformAccessVersionClaim) ||
            await ResolveAsync(principal.GetPresenters()[0], cancellationToken) != AccountAudience.Public))
            return false;
        if (grants is not null && !await grants.ValidateTokenAsync(account.Id, principal, cancellationToken))
            return false;
        var presenters = principal.GetPresenters();
        if (presenters.Length == 1 && (ApplicationGrantValidation.UsesIndependentAdmission(configuration, presenters[0]) ||
            ApplicationGrantValidation.IdentityTicket(principal)))
            return grants is not null && account.EmailConfirmed && !account.EmailActivationPending &&
                !principal.HasClaim(c => c.Type is PlatformAccessVersionClaim or PublicLoginContextClaim);
        if (principal.HasClaim(PublicLoginContextClaim, "true"))
            return Allows(account, AccountAudience.Public);

        if (principal.HasClaim(claim => claim.Type == PlatformAccessVersionClaim))
            return account.Audience == AccountAudience.Platform && MatchesPlatformVersion(account, principal);

        // Legacy artifacts have no context claim. Only look up the presenter when a grant actually changed.
        if (account.PlatformAccessVersion == 0)
            return true;
        return presenters.Length == 1 && await ResolveAsync(presenters[0], cancellationToken) == AccountAudience.Public
            && Allows(account, AccountAudience.Public);
    }

    internal async Task<bool> AllowsRegistrationAsync(string clientId, CancellationToken cancellationToken)
    {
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
