using PandaAuth.Shared;

namespace PandaAuth.Server.Domain;

internal enum TenantTotpMode
{
    Legacy = 0,
    Disabled = 1,
    Required = 2,
}

internal sealed class TenantTotpPolicy
{
    internal const int SingletonId = 1;

    public int Id { get; private set; } = SingletonId;
    public string? Tenant { get; private set; }
    public TenantTotpMode Mode { get; private set; }
    public long Revision { get; private set; }

    internal bool TryActivate(TenantId tenant)
    {
        if (Mode != TenantTotpMode.Legacy || tenant.Value is null)
            return false;

        Tenant = tenant.Value;
        Mode = TenantTotpMode.Disabled;
        Revision = 1;
        return true;
    }

    internal bool TrySetRequired(TenantId tenant, long expectedRevision, bool required)
    {
        if (Mode == TenantTotpMode.Legacy || Tenant != tenant.Value || Revision != expectedRevision)
            return false;

        var nextMode = required ? TenantTotpMode.Required : TenantTotpMode.Disabled;
        if (Mode != nextMode)
        {
            Revision = checked(Revision + 1);
            Mode = nextMode;
        }

        return true;
    }
}
