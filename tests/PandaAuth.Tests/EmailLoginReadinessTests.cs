using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using Xunit;

namespace PandaAuth.Tests;

public sealed class EmailLoginReadinessTests
{
    [PostgresFact]
    public async Task AuditReportsCountsWithoutRevealingIdentifiersOrChangingAccounts()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using (var db = fixture.Context())
        {
            db.Users.AddRange(
                new PandaUser { UserName = "legacy@example.test", NormalizedUserName = "LEGACY@EXAMPLE.TEST" },
                new PandaUser
                {
                    UserName = "member", NormalizedUserName = "MEMBER",
                    Email = "legacy@example.test", NormalizedEmail = "LEGACY@EXAMPLE.TEST", Audience = AccountAudience.Public,
                },
                new PandaUser
                {
                    UserName = "stale", NormalizedUserName = "STALE", Email = "not-an-email",
                    NormalizedEmail = "STALE_VALUE", Audience = AccountAudience.Public, EmailConfirmed = true,
                });
            await db.SaveChangesAsync();
        }

        using var output = new StringWriter();
        Assert.Equal(0, await EmailLoginReadinessCommand.RunAsync(fixture.ConnectionString, output));
        using var result = JsonDocument.Parse(output.ToString());
        Assert.Equal(4, result.RootElement.GetProperty("activeAccounts").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("missingEmail").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("unverifiedEmail").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("invalidEmail").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("normalizationMismatches").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("emailMatchesAnotherUsername").GetInt32());
        Assert.DoesNotContain("@", output.ToString());
        Assert.DoesNotContain(fixture.UserId, output.ToString());
        await using var verification = fixture.Context();
        Assert.Equal(4, await verification.Users.CountAsync());
    }
}
