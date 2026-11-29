using PandaAuth.Server.Configuration;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class TenantTotpPolicyScope
{
    // The deployment must independently establish that its database belongs exclusively to this tenant.
    internal static TenantId? Resolve(AuthOptions options, string? dedicatedTenant)
    {
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out var issuer)
            || issuer.Scheme != Uri.UriSchemeHttps
            || issuer.AbsolutePath != "/"
            || issuer.UserInfo.Length != 0 || issuer.Query.Length != 0 || issuer.Fragment.Length != 0
            || !TenantCanonicalHost.TryParse(issuer.Host, out var tenant, out var product, out var zone)
            || product != TenantProduct.PandaAuth
            || tenant.Value != dedicatedTenant
            || !string.Equals(TenantCanonicalHost.For(tenant, product, zone), issuer.Host, StringComparison.OrdinalIgnoreCase))
            return null;

        var authRoutes = options.TenantRouting.Bindings.Where(binding => binding.Product == TenantProduct.PandaAuth);
        if (authRoutes.Any(binding => binding.TenantId != tenant.Value))
            return null;

        if (options.TenantRouting.Enabled && !authRoutes.Any(binding =>
            binding.Zone == zone && binding.State == TenantRouteState.Ready && binding.RouteRevision >= 1))
            return null;

        return tenant;
    }
}
