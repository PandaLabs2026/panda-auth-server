using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PandaAuth.Server.Configuration;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SingleAdminMigrationRequestTests
{
    [Fact]
    public void MatchesOnlyTheIndependentlyPinnedRequestAndUnchangedLiveScope()
    {
        static string Hash(byte[] input) => Convert.ToHexStringLower(SHA256.HashData(input));
        var owner = new ApplicationGrantAuditCommand.Subject("owner", true, true, true, null, false, null, false);
        var rows = ApplicationGrantAuditCommand.Compare([owner, owner with { Id = "seed" }],
            new Dictionary<string, string[]> { ["owner"] = ["read"] });
        var live = new SingleAdminMigrationRequest.Deployment("aliyun-fleet", ApplicationGrantAuditCommand.Issuer,
            new string('a', 64), new string('b', 64));
        var baseline = JsonSerializer.SerializeToUtf8Bytes(new
            { issuer = live.Issuer, accounts = 2, review = 3, differences = rows });
        var request = new
        {
            schema = 1, purpose = "account-single-admin-migration-request", requestId = new string('c', 32),
            issuedAt = 100, expiresAt = 1000, environment = live.Environment, issuer = live.Issuer,
            artifactSha256 = live.ArtifactSha256, configSha256 = live.ConfigSha256,
            baselineSha256 = Hash(baseline), ownerSha256 = Hash("owner"u8.ToArray()),
            excludedSha256 = Hash("seed"u8.ToArray()), grant = new[] { "account-admin", "identity-admin" },
            exclude = new[] { "identity-admin" }, expectedVersion = 0
        };
        var raw = JsonSerializer.SerializeToUtf8Bytes(request);
        var pin = Hash(raw);
        SingleAdminMigrationRequest.Scope? Check(byte[] payload, string? approved, long time = 100,
            string subject = "owner", string excluded = "seed", SingleAdminMigrationRequest.Deployment? deployment = null) =>
            SingleAdminMigrationRequest.Match(payload, approved, deployment ?? live, baseline, subject, excluded, 2,
                rows, DateTimeOffset.FromUnixTimeSeconds(time));

        Assert.Equal(request.requestId, Check(raw, pin)?.RequestId);
        Assert.Null(Check(raw, null));
        Assert.Null(Check([.. raw, 10], pin));
        Assert.Null(Check(raw, pin, 99));
        Assert.Null(Check(raw, pin, 1000));
        Assert.Null(Check(raw, pin, subject: "seed", excluded: "owner"));
        Assert.Null(Check(raw, pin, deployment: live with { ConfigSha256 = new string('d', 64) }));
        Assert.Null(Check(raw, pin, deployment: live with { ArtifactSha256 = new string('e', 64) }));
        foreach (var altered in new[]
        {
            JsonSerializer.SerializeToUtf8Bytes(request with { expiresAt = 1001 }),
            JsonSerializer.SerializeToUtf8Bytes(request with { grant = new[] { "account-admin" } }),
            JsonSerializer.SerializeToUtf8Bytes(request with { exclude = Array.Empty<string>() }),
            JsonSerializer.SerializeToUtf8Bytes(request with { expectedVersion = 1 }),
            Encoding.UTF8.GetBytes("{\"schema\":1," + Encoding.UTF8.GetString(raw)[1..])
        })
            Assert.Null(Check(altered, Hash(altered)));
        rows.RemoveAt(0);
        Assert.Null(Check(raw, pin));
    }
}
