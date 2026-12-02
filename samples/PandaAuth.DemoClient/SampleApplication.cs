using System.Text.RegularExpressions;
using PandaAuth.Shared;

namespace PandaAuth.DemoClient;

internal sealed partial class SampleApplication
{
    internal const string IntrospectionClient = "demo-application-authorization";

    public required string Key { get; init; }
    public required string DisplayName { get; init; }
    public required Uri Origin { get; init; }
    public required Uri AuthorizationPage { get; init; }
    public required Uri Issuer { get; init; }
    public required string WebClientId { get; init; }
    public required string WebClientSecret { get; init; }
    public required string Audience { get; init; }
    public required string IntrospectionSecret { get; init; }
    public required string Scope { get; init; }
    public required string Role { get; init; }

    internal static SampleApplication? Load(IConfiguration configuration, Uri issuer)
    {
        var settings = configuration.GetSection("ApplicationAdmin");
        var key = settings["ApplicationKey"];
        if (key is null) return null;
        var role = settings["Role"] ?? "admin";
        if (!ValidKey(key) || !ValidKey(role))
            throw new InvalidOperationException("ApplicationAdmin requires a valid application key and role key.");
        if (!Uri.TryCreate(Required("PublicOrigin"), UriKind.Absolute, out var origin)
            || origin.Scheme != Uri.UriSchemeHttps || origin.PathAndQuery != "/" || origin.Fragment.Length != 0
            || origin.UserInfo.Length != 0 || issuer.UserInfo.Length != 0 || issuer.PathAndQuery != "/" || issuer.Fragment.Length != 0
            || (issuer.Scheme != Uri.UriSchemeHttps && !(issuer.Scheme == Uri.UriSchemeHttp && issuer.IsLoopback)))
            throw new InvalidOperationException("ApplicationAdmin requires an HTTPS public origin and a trusted HTTPS or loopback issuer.");

        return new SampleApplication
        {
            Key = key, DisplayName = Required("DisplayName"), Origin = origin, Issuer = issuer,
            AuthorizationPage = new Uri(issuer, "/" + PandaAuthApplicationDelegationApi.BrowserArea + "/"
                + QueryString.Create("applicationKey", key).Value),
            WebClientId = Required("WebClientId"), WebClientSecret = Required("WebClientSecret"),
            Audience = Required("Audience"), IntrospectionSecret = Required("IntrospectionSecret"),
            Scope = Required("Scope"), Role = role,
        };

        string Required(string field) => settings[field] is { } value && !string.IsNullOrWhiteSpace(value)
            ? value : throw new InvalidOperationException("Missing ApplicationAdmin:" + field);
    }

    private static bool ValidKey(string value) => value.Length is > 0 and <= 63 && KeyPattern().IsMatch(value);

    [GeneratedRegex(@"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();
}
