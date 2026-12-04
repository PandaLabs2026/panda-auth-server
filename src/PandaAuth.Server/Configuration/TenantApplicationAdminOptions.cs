namespace PandaAuth.Server.Configuration;

public sealed class TenantApplicationAdminOptions
{
    // The instance database must belong exclusively to this tenant.
    public string? DedicatedTenant { get; set; }
    public bool WritesEnabled { get; set; }
    public bool MigrationImportEnabled { get; set; }
    public Dictionary<string, string> Applications { get; set; } = new(StringComparer.Ordinal);
    public TenantApplicationAdminDecisionOptions Decision { get; set; } = new();
    public TenantApplicationAdminQualificationOptions Qualification { get; set; } = new();

    internal static bool IsSubject(string? value)
        => value is { Length: > 0 and <= 450 } && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);
}

public sealed class TenantApplicationAdminDecisionOptions
{
    public string Origin { get; set; } = "";
    public string InstanceKey { get; set; } = "";
    public string ClientId { get; set; } = "";
}

public sealed class TenantApplicationAdminQualificationOptions
{
    public string InstanceKey { get; set; } = "";
    public string Origin { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
}
