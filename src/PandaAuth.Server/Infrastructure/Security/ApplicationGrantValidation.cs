using System.Globalization;
using System.Security.Claims;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class ApplicationGrantValidation(ApplicationGrantStore store, IConfiguration? configuration = null)
{
    internal const string VersionClaim = "panda_application_grant_version";

    internal static bool UsesIndependentAdmission(IConfiguration? config, string? client) =>
        client is "panda-account-admin-web" or FirstPartyClients.CloudConsoleWeb or FirstPartyClients.PandamadeAdmin &&
        AccountAdmission.IsUnified(config) && AccountEmailLogin.Required(config, client) &&
        config!.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{Application(client)}");

    internal static bool IdentityEnabled(IConfiguration? config, string? client) =>
        client == PandaAuthAdminApi.ClientId && UsesIndependentAdmission(config, "panda-account-admin-web") &&
        config!.GetValue<bool>("Auth:ApplicationGrants:AdminShell") &&
        config!.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}");

    internal static bool IdentityCallback(IConfiguration? config, OpenIddictRequest request) =>
        IdentityEnabled(config, request.ClientId) &&
        request.RedirectUri == Configuration.AccountIdentityCallbackRegistrationCommand.LoginCallback;

    internal static bool IdentityTicket(ClaimsPrincipal? source) =>
        source?.HasClaim(c => c.Type == VersionClaim && c.Value.StartsWith("workspace:", StringComparison.Ordinal)) == true;

    internal bool UsesShell(string? client) =>
        client == "panda-account-admin-web" && UsesIndependentAdmission(configuration, client) &&
        configuration!.GetValue<bool>("Auth:ApplicationGrants:AdminShell") &&
        configuration!.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}");

    internal readonly record struct ShellAccess(long Business, long Identity)
    {
        internal bool Any => Business > 0 || Identity > 0;
        internal string Ticket => FormattableString.Invariant($"shell:{Business}:{Identity}");
    }

    // Never add a newly granted application to an existing session. A revoked side
    // drops out independently, including after a revoke/regrant between requests.
    internal async Task<ShellAccess> ShellAsync(string subject, ClaimsPrincipal? source, CancellationToken ct)
    {
        var issued = default(ShellAccess);
        if (source is not null)
        {
            var claims = source.FindAll(VersionClaim).ToArray();
            if (claims.Length != 1 || claims[0].Value.Split(':') is not ["shell", var business, var identity] ||
                !long.TryParse(business, NumberStyles.None, CultureInfo.InvariantCulture, out var b) ||
                !long.TryParse(identity, NumberStyles.None, CultureInfo.InvariantCulture, out var i)) return default;
            issued = new(b, i);
            if (issued.Ticket != claims[0].Value || !issued.Any) return default;
        }
        var versions = await store.AdminVersionsAsync(subject, ct);
        long Current(string application, long previous)
        {
            var value = versions.GetValueOrDefault(application);
            return source is null || value == previous ? value : 0;
        }
        return new(Current(ApplicationGrant.AccountAdmin, issued.Business),
            Current(ApplicationGrant.IdentityAdmin, issued.Identity));
    }

    private static string? Application(string? client) => client switch
    {
        FirstPartyClients.PandamadeAdmin => ApplicationGrant.PandaMadeAdmin,
        FirstPartyClients.CloudConsoleWeb => ApplicationGrant.CloudConsole,
        PandaAuthAdminApi.ClientId => ApplicationGrant.IdentityAdmin,
        "panda-account-admin-web" => ApplicationGrant.AccountAdmin,
        _ => null
    };

    // Only previously approved clients move to versioned admission. Once a credential
    // carries a version it remains bound even during a configuration rollback.
    internal async Task<bool> ValidateAsync(string subject, string? client, ClaimsPrincipal? source,
        ClaimsPrincipal? destination, CancellationToken ct, bool workspace = false)
    {
        workspace |= IdentityTicket(source);
        if (workspace && !IdentityEnabled(configuration, client)) return false;
        if (UsesShell(client))
        {
            var access = await ShellAsync(subject, source, ct);
            if (!access.Any) return false;
            if (destination?.Identity is ClaimsIdentity shell)
                shell.AddClaim(new Claim(VersionClaim, access.Ticket).SetDestinations(OpenIddictConstants.Destinations.AccessToken));
            return true;
        }
        var key = Application(client);
        var versions = source?.FindAll(VersionClaim).ToArray() ?? [];
        if (key is null) return versions.Length == 0;
        if (versions.Length == 0 && configuration?.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{key}") != true)
            return true;
        // Product clients cannot combine legacy eligibility with independent grants.
        if (key is ApplicationGrant.CloudConsole or ApplicationGrant.PandaMadeAdmin && !UsesIndependentAdmission(configuration, client)) return false;
        if (source is not null && versions.Length != 1) return false;
        var current = await store.ReadAsync(subject, key, ct);
        if (!current.Enabled || current.Version <= 0) return false;
        // Separate pre-cutover tickets from credentials issued without platform membership.
        var prefix = workspace ? "workspace:" : UsesIndependentAdmission(configuration, client) ? "independent:" : "";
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
