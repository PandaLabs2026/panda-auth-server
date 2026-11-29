using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantTotpPolicyStateTests
{
    [Fact]
    public void Activation_defaults_to_disabled_and_cannot_overwrite_an_enabled_policy()
    {
        var tenant = TenantId.Parse("t0042");
        var policy = new TenantTotpPolicy();
        Assert.Equal(TenantTotpMode.Legacy, policy.Mode);
        Assert.Equal(0, policy.Revision);

        Assert.True(policy.TryActivate(tenant));
        Assert.Equal(TenantTotpMode.Disabled, policy.Mode);
        Assert.Equal(1, policy.Revision);

        Assert.True(policy.TrySetRequired(tenant, 1, required: true));
        Assert.False(policy.TryActivate(tenant));
        Assert.Equal(TenantTotpMode.Required, policy.Mode);
        Assert.Equal(2, policy.Revision);
    }

    [Fact]
    public void Changing_policy_requires_the_active_tenant_and_current_revision()
    {
        var tenant = TenantId.Parse("t0042");
        var other = TenantId.Parse("t0043");
        var policy = new TenantTotpPolicy();

        Assert.False(policy.TrySetRequired(tenant, 0, required: true));
        Assert.True(policy.TryActivate(tenant));
        Assert.False(policy.TrySetRequired(other, 1, required: true));
        Assert.False(policy.TrySetRequired(tenant, 0, required: true));
        Assert.True(policy.TrySetRequired(tenant, 1, required: false));
        Assert.Equal(1, policy.Revision);
        Assert.True(policy.TrySetRequired(tenant, 1, required: true));
        Assert.True(policy.TrySetRequired(tenant, 2, required: false));
        Assert.Equal(TenantTotpMode.Disabled, policy.Mode);
        Assert.Equal(3, policy.Revision);
    }
}
