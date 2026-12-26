using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using PandaAuth.Server.Configuration;

namespace PandaAuth.Server.Features.Admin;

// Publisher-owned read-only directories. No path or approval is accepted from an HTTP request.
// The publisher must refresh the live measurement under the release locks, independently
// of the request. An old container, an absent approval or a stopped publisher fails closed.
internal sealed class SingleAdminRelease(IConfiguration config, TimeProvider clock, ILogger<SingleAdminRelease> logger) : ISingleAdminRelease
{
    private const string ApprovalRoot = "/run/panda-auth/single-admin-approval";
    private const string RuntimeRoot = "/run/panda-auth/single-admin-runtime";
    private sealed record Approval(string Status, string RequestDigest, string AuthorizationRef);
    private sealed record Measurement(string MachineId, string Instance, long ObservedAt,
        string ArtifactSha256, string ConfigSha256, string Owner, string Excluded, JsonElement Operators);

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static bool ReadOnlyMount(string path) =>
        File.ReadLines("/proc/self/mountinfo").Select(line => line.Split(' '))
            .Any(fields => fields.Length > 5 && fields[4] == path && fields[5].Split(',').Contains("ro"));

    private static async Task<byte[]> ReadAsync(string root, string name, int limit, CancellationToken ct)
    {
        var file = new FileInfo(Path.Combine(root, name));
        if (!OperatingSystem.IsLinux() || file.LinkTarget is not null ||
            file.UnixFileMode != UnixFileMode.UserRead || file.Length <= 0 || file.Length > limit)
            throw new InvalidDataException();
        await using var stream = file.OpenRead();
        var bytes = new byte[(int)file.Length];
        await stream.ReadExactlyAsync(bytes, ct);
        if (stream.ReadByte() != -1) throw new InvalidDataException();
        return bytes;
    }

    internal enum Failure { None, Configuration, Mount, File, Approval, Reference, Measurement, Stale, Expired, Operators, Format }

    private SingleAdminBatch? Reject(Failure reason)
    {
        logger.LogWarning("Single admin release rejected at {Stage}", reason);
        return null;
    }

    public async Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux() || config["Auth:Issuer"] != ApplicationGrantAuditCommand.Issuer ||
            !config.GetValue<bool>("IdentityWorkspace:SingleAdminMigration")) return Reject(Failure.Configuration);
        try
        {
            if (!ReadOnlyMount(ApprovalRoot) || !ReadOnlyMount(RuntimeRoot)) return Reject(Failure.Mount);
            var request = await ReadAsync(RuntimeRoot, "request.json", 4096, ct);
            var baseline = await ReadAsync(RuntimeRoot, "baseline.json", 65536, ct);
            var measurement = await ReadAsync(RuntimeRoot, "measurement.json", 65536, ct);
            var approval = await ReadAsync(ApprovalRoot, "approval.json", 1024, ct);
            var batch = Bind(approval, measurement, request, baseline, clock.GetUtcNow(), out var failure);
            return batch ?? Reject(failure);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return Reject(Failure.File);
        }
    }

    internal static SingleAdminBatch? Bind(byte[] approval, byte[] measurement, byte[] request,
        byte[] baseline, DateTimeOffset now, out Failure failure)
    {
        try
        {
            failure = Failure.Approval;
            var pin = JsonSerializer.Deserialize<Approval>(approval, Options);
            if (pin is not { Status: "approved" } ||
                pin.RequestDigest != Convert.ToHexStringLower(SHA256.HashData(request))) return null;
            failure = Failure.Reference;
            using var document = JsonDocument.Parse(request, new JsonDocumentOptions { AllowDuplicateProperties = false });
            var root = document.RootElement;
            if (root.GetProperty("purpose").GetString() != "account-single-admin-migration-request" ||
                root.GetProperty("requestId").GetString() is not { Length: 32 } id ||
                id.Any(c => !char.IsAsciiHexDigitLower(c)) ||
                pin.AuthorizationRef != "auth-aliyun-single-admin:" + id) return null;
            failure = Failure.Measurement;
            var live = JsonSerializer.Deserialize<Measurement>(measurement, Options);
            var time = now.ToUnixTimeSeconds();
            if (live is not { MachineId: "aliyun-sh-01", Instance: "fleet" }) return null;
            failure = Failure.Stale;
            if (live.ObservedAt > time || live.ObservedAt < time - 60 ||
                live.ObservedAt < root.GetProperty("issuedAt").GetInt64()) return null;
            failure = Failure.Expired;
            if (time >= root.GetProperty("expiresAt").GetInt64()) return null;
            failure = Failure.Operators;
            if (string.IsNullOrWhiteSpace(live.Owner) || string.IsNullOrWhiteSpace(live.Excluded) ||
                live.Owner == live.Excluded || live.Operators.ValueKind != JsonValueKind.Object) return null;
            var operators = live.Operators.GetRawText();
            var map = ApplicationGrantAuditCommand.Operators(operators);
            if (map.Count != 1 || map.GetValueOrDefault(live.Owner) is not ["read"]) return null;
            failure = Failure.None;
            return new(live.Owner, live.Excluded, pin.RequestDigest,
                new("aliyun-fleet", ApplicationGrantAuditCommand.Issuer, live.ArtifactSha256, live.ConfigSha256),
                request, baseline, operators);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException
            or InvalidDataException or FormatException or ArgumentException)
        {
            failure = Failure.Format;
            return null;
        }
    }
}
