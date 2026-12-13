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
using PandaAuth.Shared;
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

    [Theory]
    [InlineData(AccountAudience.Platform, AccountAudience.Public, true)]
    [InlineData(AccountAudience.Platform, AccountAudience.Platform, true)]
    [InlineData(AccountAudience.Public, AccountAudience.Public, true)]
    [InlineData(AccountAudience.Public, AccountAudience.Platform, false)]
    [InlineData((AccountAudience)99, AccountAudience.Public, false)]
    [InlineData(AccountAudience.Platform, null, false)]
    public void UnifiedAdmissionRecognizesPlatformAccessAsAnAdditionalGrant(
        AccountAudience account, AccountAudience? client, bool allowed)
    {
        Assert.Equal(allowed, AccountAdmission.Allows(account, client, unified: true));
    }

    [Fact]
    public void NewAccountHasNoPlatformAdmission()
    {
        var user = new PandaUser();
        Assert.Equal(AccountAudience.Public, user.Audience);
        Assert.False(AccountAdmission.Allows(user.Audience, AccountAudience.Platform, unified: true));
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
        var audienceMigration = Assert.Single(migrations, migration => migration.EndsWith("_AddAccountAudience", StringComparison.Ordinal));
        var previousMigration = migrations[Array.IndexOf(migrations, audienceMigration) - 1];
        var error = await Assert.ThrowsAsync<PostgresException>(() =>
            db.GetService<IMigrator>().MigrateAsync(previousMigration));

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

        await fixture.RegisterClientAsync("platform-admission-test");
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(new PandaUser
            {
                UserName = "public-member",
                Email = "public-member@example.test",
                EmailConfirmed = true,
                Audience = AccountAudience.Public,
            }, fixture.AdminPassword)).Succeeded);
        }

        using var browser = fixture.Browser();
        await fixture.IssueAsync(browser, "platform-admission-test", "openid");
        var result = await fixture.IssueAsync(browser, clientId, "openid", userName: "public-member");
        Assert.False(string.IsNullOrWhiteSpace(result.GetProperty("access_token").GetString()));
    }

    [PostgresFact]
    public async Task PlatformClientCannotSelectPublicRegistration()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            settings: new Dictionary<string, string> { ["Auth:PublicRegistration:Enabled"] = "true" });
        const string clientId = "platform-registration-test";
        await fixture.RegisterClientAsync(clientId);
        using var browser = fixture.Browser();
        using var response = await browser.GetAsync(
            "/connect/authorize?client_id=" + clientId +
            "&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback&response_type=code&scope=openid" +
            "&state=registration-state&nonce=registration-nonce&code_challenge_method=S256" +
            "&code_challenge=" + new string('a', 43) +
            "&" + PandaAuthPublicRegistration.IntentParameter + "=" + PandaAuthPublicRegistration.IntentValue);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var callback = response.Headers.Location!;
        Assert.Equal("/callback", callback.AbsolutePath);
        Assert.Equal("invalid_request",
            Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(callback.Query)["error"].ToString());
    }
}
