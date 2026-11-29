using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantTotpPolicyScopeTests
{
    [Theory]
    [InlineData("t0042", "https://t0042-auth.s001.pandacloud.cc/", true)]
    [InlineData("t0042", "https://t0042-auth.s001.pandalabs.cn/", false)]
    [InlineData("t0042", "https://t0042-auth.pandacloud.cc/", true)]
    [InlineData("t0042", "https://t0043-auth.s001.pandacloud.cc/", false)]
    [InlineData("t0042", "https://t0042-asst.s001.pandacloud.cc/", false)]
    [InlineData("t0042", "https://auth.appliket.com/", false)]
    [InlineData("t0042", "https://t0042-auth.s001.pandacloud.cc/other/", false)]
    [InlineData("", "https://t0042-auth.s001.pandacloud.cc/", false)]
    public void Requires_an_explicit_tenant_matching_the_auth_issuer(string tenant, string issuer, bool allowed)
    {
        var options = new AuthOptions { Issuer = issuer };
        Assert.Equal(allowed, TenantTotpPolicyScope.Resolve(options, tenant) is not null);
    }

    [Theory]
    [InlineData("t0042", TenantRouteState.Ready, true)]
    [InlineData("t0042", TenantRouteState.Draining, false)]
    [InlineData("t0043", TenantRouteState.Ready, false)]
    public void Routing_enabled_requires_a_matching_ready_auth_route(
        string routeTenant, TenantRouteState state, bool allowed)
    {
        var options = new AuthOptions
        {
            Issuer = "https://t0042-auth.s001.pandacloud.cc/",
            TenantRouting = new TenantRoutingOptions
            {
                Enabled = true,
                Bindings = [new TenantRouteBindingOptions
                {
                    TenantId = routeTenant, Product = TenantProduct.PandaAuth, State = state,
                }],
            },
        };

        Assert.Equal(allowed, TenantTotpPolicyScope.Resolve(options, "t0042") is not null);
    }

    [Fact]
    public void Refuses_to_treat_multi_tenant_auth_routing_as_a_dedicated_database()
    {
        var options = new AuthOptions
        {
            Issuer = "https://t0042-auth.s001.pandacloud.cc/",
            TenantRouting = new TenantRoutingOptions
            {
                Enabled = true,
                Bindings =
                [
                    new TenantRouteBindingOptions { TenantId = "t0042", Product = TenantProduct.PandaAuth },
                    new TenantRouteBindingOptions { TenantId = "t0043", Product = TenantProduct.PandaAuth },
                ],
            },
        };

        Assert.Null(TenantTotpPolicyScope.Resolve(options, "t0042"));
    }
}
