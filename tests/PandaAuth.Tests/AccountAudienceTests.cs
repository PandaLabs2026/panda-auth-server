using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AccountAudienceTests
{
    [Theory]
    [InlineData(AccountAudience.Platform, AccountAudience.Platform, true)]
    [InlineData(AccountAudience.Public, AccountAudience.Public, true)]
    [InlineData(AccountAudience.Platform, AccountAudience.Public, false)]
    [InlineData(AccountAudience.Public, AccountAudience.Platform, false)]
    [InlineData((AccountAudience)99, (AccountAudience)99, false)]
    [InlineData(AccountAudience.Public, null, false)]
    public void AccountMustMatchKnownClientAudience(
        AccountAudience account, AccountAudience? client, bool allowed)
    {
        Assert.Equal(allowed, AccountAdmission.Allows(account, client));
    }

    [Fact]
    public void LegacyAccountDefaultsToPlatform()
    {
        Assert.Equal(AccountAudience.Platform, new PandaUser().Audience);
    }

    [PostgresFact]
    public async Task PlatformCodeCannotBeExchangedAfterAccountBecomesPublic()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync("platform-admission-test");
        using var browser = fixture.Browser();

        var result = await fixture.IssueAsync(browser, "platform-admission-test",
            beforeExchange: async () =>
            {
                await using var db = fixture.Context();
                var user = await db.Users.SingleAsync(user => user.Id == fixture.UserId);
                user.Audience = AccountAudience.Public;
                await db.SaveChangesAsync();
            },
            expected: HttpStatusCode.BadRequest);

        Assert.Equal("invalid_grant", result.GetProperty("error").GetString());
    }

    [PostgresFact]
    public async Task MigrationCannotDiscardPublicAccountClassification()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var db = fixture.Context();
        var user = await db.Users.SingleAsync(user => user.Id == fixture.UserId);
        user.Audience = AccountAudience.Public;
        await db.SaveChangesAsync();

        var migrations = db.Database.GetMigrations().ToArray();
        Assert.EndsWith("_AddAccountAudience", migrations[^1]);
        var error = await Assert.ThrowsAsync<PostgresException>(() =>
            db.GetService<IMigrator>().MigrateAsync(migrations[^2]));

        Assert.Equal(PostgresErrorCodes.CheckViolation, error.SqlState);
        Assert.Equal(AccountAudience.Public,
            await db.Users.Where(user => user.Id == fixture.UserId).Select(user => user.Audience).SingleAsync());
    }

    [PostgresFact]
    public async Task PublicAccountCanExchangeCodeForRegisteredPublicClient()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        const string clientId = "public-admission-test";
        await fixture.RegisterClientAsync(clientId);
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var client = (await applications.FindByClientIdAsync(clientId))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, client);
            descriptor.Properties[AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public");
            await applications.UpdateAsync(client, descriptor);
        }

        await using (var db = fixture.Context())
        {
            var user = await db.Users.SingleAsync(user => user.Id == fixture.UserId);
            user.Audience = AccountAudience.Public;
            await db.SaveChangesAsync();
        }

        using var browser = fixture.Browser();
        var result = await fixture.IssueAsync(browser, clientId, "openid");
        Assert.False(string.IsNullOrWhiteSpace(result.GetProperty("access_token").GetString()));
    }
}
