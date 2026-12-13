using System.Globalization;
using System.Security.Claims;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class ApplicationGrantValidation(ApplicationGrantStore store, IConfiguration? configuration = null)
{
    internal const string VersionClaim = "panda_application_grant_version";

    internal static bool UsesIndependentAdmission(IConfiguration? config, string? client) =>
        client == "panda-account-admin-web" && AccountAdmission.IsUnified(config) &&
        AccountEmailLogin.Required(config, client) &&
        config?.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}") == true;

    private static string? Application(string? client) => client switch
    {
        PandaAuthAdminApi.ClientId => ApplicationGrant.IdentityAdmin,
        "panda-account-admin-web" => ApplicationGrant.AccountAdmin,
        _ => null
    };

    // Only previously approved clients move to versioned admission. Once a credential
    // carries a version it remains bound even during a configuration rollback.
    internal async Task<bool> ValidateAsync(string subject, string? client, ClaimsPrincipal? source,
        ClaimsPrincipal? destination, CancellationToken ct)
    {
        var key = Application(client);
        var versions = source?.FindAll(VersionClaim).ToArray() ?? [];
        if (key is null) return versions.Length == 0;
        if (versions.Length == 0 && configuration?.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{key}") != true)
            return true;
        if (source is not null && versions.Length != 1) return false;
        var current = await store.ReadAsync(subject, key, ct);
        if (!current.Enabled || current.Version <= 0) return false;
        // Separate pre-cutover tickets from credentials issued without platform membership.
        var prefix = UsesIndependentAdmission(configuration, client) ? "independent:" : "";
        var value = prefix + key + ":" + current.Version.ToString(CultureInfo.InvariantCulture);
        if (source is not null && versions[0].Value != value) return false;
        if (destination?.Identity is ClaimsIdentity identity)
            identity.AddClaim(new Claim(VersionClaim, value).SetDestinations(OpenIddictConstants.Destinations.AccessToken));
        return true;
    }

    internal Task<bool> ValidateTokenAsync(string subject, ClaimsPrincipal principal, CancellationToken ct)
    {
        var presenters = principal.GetPresenters();
        if (presenters.Length != 1 && (presenters.Any(p => Application(p) is not null)
            || principal.HasClaim(c => c.Type == VersionClaim))) return Task.FromResult(false);
        return ValidateAsync(subject, presenters.Length == 1 ? presenters[0] : null, principal, null, ct);
    }
}
