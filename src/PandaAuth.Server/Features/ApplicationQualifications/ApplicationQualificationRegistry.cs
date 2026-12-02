using System.Security.Cryptography;
using System.Text;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.ApplicationQualifications;

internal sealed class ApplicationQualificationRegistry(
    Uri? issuer, IReadOnlyList<ApplicationQualificationBinding> bindings)
{
    internal Uri? Issuer { get; } = issuer;

    private readonly Dictionary<string, ApplicationQualificationBinding> byRole =
        bindings.ToDictionary(binding => binding.ApplicationKey + "/" + binding.RoleKey, StringComparer.Ordinal);

    private readonly Dictionary<string, ApplicationQualificationBinding> byInstance =
        bindings.ToDictionary(binding => binding.InstanceKey, StringComparer.Ordinal);

    internal ApplicationQualificationBinding? ForRole(string app, string role) => byRole.GetValueOrDefault(app + "/" + role);
    internal ApplicationQualificationBinding? ForInstance(string instanceKey) => byInstance.GetValueOrDefault(instanceKey);
    internal bool RequiresQualification(string qualifiedRole) => byRole.ContainsKey(qualifiedRole);

    internal string Fingerprint(ApplicationQualificationBinding binding)
    {
        // Rotation of service credentials keeps grants bound to the same provider instance.
        var origin = new Uri(binding.QualificationOrigin);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Join('\n', Issuer!.AbsoluteUri, origin.AbsoluteUri, binding.InstanceKey, binding.ApplicationKey, binding.RoleKey))));
    }

    internal static ApplicationQualificationRegistry Load(IConfiguration configuration, string? issuer)
    {
        var configured = configuration.GetSection("Auth:ApplicationQualifications:Bindings")
            .Get<ApplicationQualificationBinding[]>() ?? [];
        if (configured.Length == 0) return new(null, []);
        if (!TryOrigin(issuer, out var issuerUri) || configured.Length > 64)
            throw Invalid();

        var roles = new HashSet<(string, string)>();
        var instances = new HashSet<string>(StringComparer.Ordinal);
        var clients = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in configured)
        {
            if (!Key(item.ApplicationKey) || !Key(item.RoleKey) || !Key(item.InstanceKey)
                || !TryOrigin(item.QualificationOrigin, out var provider) || provider == issuerUri
                || !Identifier(item.LookupClientId) || !Identifier(item.LookupScope) || !Identifier(item.DecisionClientId)
                || !Identifier(item.DecisionScope) || !Identifier(item.DecisionAudience)
                || FirstPartyClients.All.Contains(item.LookupClientId) || FirstPartyClients.All.Contains(item.DecisionClientId)
                || item.LookupScope == item.DecisionScope || item.DecisionAudience is
                    PandaAuthAdminApi.Audience or PandaAuthApplicationDelegationApi.Audience or PandaAuthSessionApi.Audience
                || item.LookupClientSecret.Length is < 32 or > 1024
                || item.LookupClientSecret.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
                || !roles.Add((item.ApplicationKey, item.RoleKey)) || !instances.Add(item.InstanceKey)
                || !clients.Add(item.LookupClientId) || !clients.Add(item.DecisionClientId))
                throw Invalid();
        }
        return new(issuerUri, configured);
    }

    private static bool Key(string key) => key.Length is > 0 and <= 63 && AdminApplicationRolesController.IsRoleKey(key);

    private static bool Identifier(string value) => value.Length is > 0 and <= 200
        && !value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));

    private static bool TryOrigin(string? value, out Uri? origin) =>
        Uri.TryCreate(value, UriKind.Absolute, out origin) && value is { Length: > 0 and <= 2048 } && value.Trim() == value
        && origin.Scheme == Uri.UriSchemeHttps && origin.AbsolutePath == "/"
        && origin.Query.Length == 0 && origin.Fragment.Length == 0 && origin.UserInfo.Length == 0;

    private static InvalidOperationException Invalid() => new("Invalid application qualification registration.");
}

internal sealed class ApplicationQualificationBinding
{
    public string ApplicationKey { get; init; } = "";
    public string RoleKey { get; init; } = "";
    public string InstanceKey { get; init; } = "";
    public string QualificationOrigin { get; init; } = "";
    public string LookupClientId { get; init; } = "";
    public string LookupClientSecret { get; init; } = "";
    public string LookupScope { get; init; } = "";
    public string DecisionClientId { get; init; } = "";
    public string DecisionAudience { get; init; } = "";
    public string DecisionScope { get; init; } = "";
}
