using System.Security.Claims;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class OrganizationOperator
{
    internal const string Enabled = "Auth:Organization:ConsoleJoint";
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
    internal static void Project(ClaimsPrincipal principal, DateTimeOffset now, Dictionary<string, object?> response)
    {
        if (!principal.HasScope(Scopes.Roles) || principal.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") ||
            principal.HasClaim(c => c.Type is PandaAuth.Shared.PandaAuthClaims.TenantId or PandaAuth.Shared.PandaAuthClaims.TenantHost))
            return;
        var scopes = Grants.Where(g => principal.HasClaim(Claims.Role, g.Role) && principal.HasScope(g.Scope))
            .Select(g => g.Scope).ToArray();
        if (scopes.Length == 0) return;
        response["organization_scopes"] = scopes;
        if (principal.FindAll(MfaClaimTypes.Method).ToArray() is [{ Value: MfaClaimTypes.Totp }] &&
            principal.FindAll(MfaClaimTypes.VerifiedAt).ToArray() is [{ Value: var at }] &&
            RecentMfaRequirement.HasValidMfa(principal, now, TimeSpan.FromMinutes(5)))
            response["organization_totp_at"] = at;
    }
}
