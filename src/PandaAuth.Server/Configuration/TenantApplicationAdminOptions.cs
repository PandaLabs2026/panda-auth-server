namespace PandaAuth.Server.Configuration;

public sealed class TenantApplicationAdminOptions
{
    // The instance database must belong exclusively to this tenant.
    public string? DedicatedTenant { get; set; }
    public bool WritesEnabled { get; set; }
    public Dictionary<string, string> Applications { get; set; } = new(StringComparer.Ordinal);
}
