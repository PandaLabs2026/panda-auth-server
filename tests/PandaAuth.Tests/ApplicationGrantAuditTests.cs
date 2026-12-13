using PandaAuth.Server.Configuration;
using Xunit;

namespace PandaAuth.Tests;

public sealed class ApplicationGrantAuditTests
{
    [Fact]
    public void OnlyEffectiveUnrevokedPermissionsBecomeCandidates()
    {
        var ops = new Dictionary<string, string[]> { ["both"] = ["edit"], ["missing"] = ["read"], ["public"] = ["publish"] };
        var rows = ApplicationGrantAuditCommand.Compare([
            new("both", true, true, true, 2, false, null, false),
            new("missing-role", true, true, false, null, false, 1, true),
            new("ordinary", true, true, false, null, false, null, false),
            new("public", true, false, false, null, false, null, false),
            new("frozen", false, true, true, null, false, null, false)
        ], ops);
        Assert.Equal("identity-admin", Assert.Single(rows, r => r.Decision == "candidate").Application);
        Assert.Contains(rows, r => r.Subject == "both" && r.Decision == "review-revocation" && r.Version == 2);
        Assert.Contains(rows, r => r.Subject == "missing" && r.Decision == "unknown-subject");
        Assert.Contains(rows, r => r.Subject == "missing-role" && r.Decision == "unexpected-grant");
        Assert.DoesNotContain(rows, r => r.Subject == "ordinary");
        Assert.Equal(2, rows.Count(r => r.Decision == "review-ineligible"));
    }

    [Theory]
    [InlineData("other", "\"x\":\"read\"")]
    [InlineData("https://auth.pandacloud.cc/", "\"x\":\"admin\"")]
    [InlineData("https://auth.pandacloud.cc/", "\"x\":\"read\",\"x\":\"publish\"")]
    public void RejectsAmbiguousInput(string issuer, string operators)
    {
        Assert.Throws<InvalidDataException>(() => ApplicationGrantAuditCommand.Operators(
            "{\"issuer\":\"" + issuer + "\",\"operators\":{" + operators + "}}"));
    }
}
