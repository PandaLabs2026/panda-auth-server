using System.Security.Claims;
using System.Text.Json;
using PandaAuth.Server.Infrastructure.Persistence;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class OrganizationOperator
{
    internal const string Enabled = "Auth:Organization:ConsoleJoint";
    internal const string RegisteredProof = "Auth:Organization:RegisteredProof";

    // Role and scope are owned by the client registration. Never issue a grant from a role alone.
    internal static async Task ProjectRegisteredAsync(ClaimsPrincipal principal, DateTimeOffset now,
        Dictionary<string, object?> response, IOpenIddictApplicationManager applications, CancellationToken ct)
    {
        var app = await applications.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb, ct);
        if (app is null || !await applications.HasClientTypeAsync(app, ClientTypes.Confidential, ct)) return;
        var properties = await applications.GetPropertiesAsync(app, ct);
        string? Read(string key) => properties.TryGetValue(key, out var item) && item.ValueKind == JsonValueKind.String
            ? item.GetString() : null;
        if (Read(AccountAdmission.AudienceProperty) != "platform" ||
            Read("operator_proof_role") is not { Length: > 0 } role ||
            Read("operator_proof_scope") is not { Length: > 0 } scope ||
            !principal.HasClaim(Claims.Role, role) || !principal.HasScope(scope)) return;
        var permissions = await applications.GetPermissionsAsync(app, ct);
        if (!permissions.Contains(Permissions.Scopes.Roles) ||
            !permissions.Contains(Permissions.Prefixes.Scope + scope)) return;
        Project(principal, now, response, [(role, scope)]);
    }

    private static readonly (string Role, string Scope)[] Grants =
    [
        ("organization-reader", "account.organizations.read"),
        ("organization-registrar", "account.organizations.register"),
        ("organization-lifecycle", "account.organizations.manage"),
        ("organization-products", "account.organizations.products"),
        ("organization-auditor", "account.organizations.audit"),
        ("organization-legacy-reader", "account.organizations.legacy.read"),
        ("organization-profile", "account.organizations.profile"),
        ("organization-resources", "account.organizations.resources"),
        ("organization-billing", "account.organizations.billing"),
        ("organization-recovery-intake", "account.organizations.recovery.intake"),
        ("organization-recovery-review", "account.organizations.recovery.review"),
        ("organization-recovery-custody", "account.organizations.recovery.custody"),
    ];

    // UserInfo is already bound to a single Console presenter and current platform membership.
    // Never infer business grants from global administrator or resource control roles.
    internal static void Project(ClaimsPrincipal principal, DateTimeOffset now, Dictionary<string, object?> response,
        (string Role, string Scope)[]? registered = null)
    {
        if (!principal.HasScope(Scopes.Roles) || principal.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") ||
            principal.HasClaim(c => c.Type is PandaAuth.Shared.PandaAuthClaims.TenantId or PandaAuth.Shared.PandaAuthClaims.TenantHost))
            return;
        var scopes = (registered ?? Grants).Where(g => principal.HasClaim(Claims.Role, g.Role) && principal.HasScope(g.Scope))
            .Select(g => g.Scope).ToArray();
        if (scopes.Length == 0) return;
        response["organization_scopes"] = scopes;
        if (principal.FindAll(MfaClaimTypes.Method).ToArray() is [{ Value: MfaClaimTypes.Totp }] &&
            principal.FindAll(MfaClaimTypes.VerifiedAt).ToArray() is [{ Value: var at }] &&
            RecentMfaRequirement.HasValidMfa(principal, now, TimeSpan.FromMinutes(5)))
            response["organization_totp_at"] = at;
    }
}
