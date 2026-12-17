using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Configuration;

// The release channel must supply the approval digest independently of the request.
// Matching the scope does not consume an approval, authorize a write or prove MFA.
internal static class SingleAdminMigrationRequest
{
    internal sealed record Deployment(string Environment, string Issuer, string ArtifactSha256, string ConfigSha256);
    internal sealed record Scope(string RequestId, string RequestSha256, long ExpiresAt);

    private sealed record Manifest(int Schema, string Purpose, string RequestId, long IssuedAt, long ExpiresAt,
        string Environment, string Issuer, string ArtifactSha256, string ConfigSha256, string BaselineSha256,
        string OwnerSha256, string ExcludedSha256, string[] Grant, string[] Exclude, int ExpectedVersion);

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static string Digest(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static bool Hex(string? value, int length) =>
        value is not null && value.Length == length && value.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    internal static Scope? Match(ReadOnlySpan<byte> request, string? approvedSha256, Deployment live,
        ReadOnlySpan<byte> baseline, string owner, string excluded, int accounts,
        List<ApplicationGrantAuditCommand.Difference> current, DateTimeOffset now)
    {
        if (request.Length is 0 or > 4096 || baseline.Length is 0 or > 65536 ||
            !Hex(approvedSha256, 64) || Digest(request) != approvedSha256 ||
            live.Environment != "aliyun-fleet" || live.Issuer != ApplicationGrantAuditCommand.Issuer ||
            !Hex(live.ArtifactSha256, 64) || !Hex(live.ConfigSha256, 64) ||
            string.IsNullOrWhiteSpace(owner) || string.IsNullOrWhiteSpace(excluded) || owner == excluded)
            return null;
        try
        {
            var m = JsonSerializer.Deserialize<Manifest>(request, Options);
            var seconds = now.ToUnixTimeSeconds();
            if (m is not { Schema: 1, Purpose: "account-single-admin-migration-request", ExpectedVersion: 0 } ||
                !Hex(m.RequestId, 32) || m.IssuedAt <= 0 || m.IssuedAt > seconds ||
                m.ExpiresAt <= seconds || m.ExpiresAt - m.IssuedAt > 900 ||
                m.Environment != live.Environment || m.Issuer != live.Issuer ||
                m.ArtifactSha256 != live.ArtifactSha256 || m.ConfigSha256 != live.ConfigSha256 ||
                m.BaselineSha256 != Digest(baseline) ||
                m.OwnerSha256 != Digest(Encoding.UTF8.GetBytes(owner)) ||
                m.ExcludedSha256 != Digest(Encoding.UTF8.GetBytes(excluded)) ||
                m.Grant is not [ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin] ||
                m.Exclude is not [ApplicationGrant.IdentityAdmin]) return null;

            var original = JsonSerializer.Deserialize<JsonElement>(baseline, Options);
            return ApplicationGrantAuditCommand.SingleAdminMatches(original, owner, excluded, false, accounts, current)
                ? new Scope(m.RequestId, approvedSha256!, m.ExpiresAt) : null;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            return null;
        }
    }
}
