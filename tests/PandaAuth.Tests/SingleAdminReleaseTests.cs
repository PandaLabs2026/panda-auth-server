using System.Security.Cryptography;
using System.Text.Json;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Admin;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SingleAdminReleaseTests
{
    [Fact]
    public void RequiresIndependentApprovalAndFreshFleetMeasurement()
    {
        var id = new string('c', 32);
        var request = JsonSerializer.SerializeToUtf8Bytes(new
        {
            purpose = "account-single-admin-migration-request", requestId = id, issuedAt = 100, expiresAt = 1000
        });
        var pin = new
        {
            status = "approved", requestDigest = Convert.ToHexStringLower(SHA256.HashData(request)),
            authorizationRef = "auth-aliyun-single-admin:" + id
        };
        var measurement = new
        {
            machineId = "aliyun-sh-01", instance = "fleet", observedAt = 200, artifactSha256 = new string('a', 64),
            configSha256 = new string('b', 64), owner = "owner", excluded = "seed",
            operators = new { issuer = ApplicationGrantAuditCommand.Issuer, operators = new { owner = "read" } }
        };
        SingleAdminRelease.Failure failure = default;
        SingleAdminBatch? Bind(object approval, object live, long time = 201) =>
            SingleAdminRelease.Bind(JsonSerializer.SerializeToUtf8Bytes(approval),
                JsonSerializer.SerializeToUtf8Bytes(live), request, [], DateTimeOffset.FromUnixTimeSeconds(time), out failure);
        Assert.Equal(pin.requestDigest, Bind(pin, measurement)?.ApprovedSha256);
        Assert.Null(Bind(pin with { status = "consumed" }, measurement));
        Assert.Equal(SingleAdminRelease.Failure.Approval, failure);
        Assert.Null(Bind(pin with { requestDigest = new string('0', 64) }, measurement));
        Assert.Null(Bind(pin with { authorizationRef = "auth-aliyun-upgrade:" + id }, measurement));
        Assert.Null(Bind(pin, measurement with { machineId = "tcloud-sh-02" }));
        Assert.Null(Bind(pin, measurement with { instance = "t0000" }));
        Assert.Null(Bind(pin, measurement with { owner = "other" }));
        Assert.Null(Bind(pin, measurement with { excluded = "owner" }));
        foreach (var permissions in new[] { "edit", "read,edit", "read,publish", "read,provision" })
        {
            Assert.Null(Bind(pin, measurement with
            {
                operators = measurement.operators with { operators = new { owner = permissions } }
            }));
            Assert.Equal(SingleAdminRelease.Failure.Operators, failure);
        }
        Assert.Null(Bind(pin, measurement with { observedAt = 99 }, 101));
        Assert.Null(Bind(pin, measurement, 199));
        Assert.NotNull(Bind(pin, measurement, 260));
        Assert.Equal(SingleAdminRelease.Failure.None, failure);
        Assert.Null(Bind(pin, measurement, 261));
        Assert.Equal(SingleAdminRelease.Failure.Stale, failure);
        Assert.Null(Bind(pin, measurement with { observedAt = 999 }, 1000));
        Assert.Equal(SingleAdminRelease.Failure.Expired, failure);
    }
}
