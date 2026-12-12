using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public class ProvisioningDirectoryTests
{
    [PostgresFact]
    public async Task Directory_checks_credential_client_and_exact_identity()
    {
        var account = Guid.NewGuid().ToString("N");
        var oasis = Guid.NewGuid().ToString("N");
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["ProvisioningDirectory:AccountToken"] = account,
            ["ProvisioningDirectory:OasisToken"] = oasis,
            [AccountAdmission.UnifiedConfigurationKey] = "true"
        });
        using var browser = fixture.Browser();
        async Task<HttpResponseMessage> Resolve(string credential, object body)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://localhost/internal/v1/provisioning/resolve");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
            request.Content = JsonContent.Create(body);
            return await browser.SendAsync(request);
        }
        var email = new { email = "security-admin@example.test" };
        Assert.Equal(HttpStatusCode.Unauthorized, (await Resolve("invalid", email)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Resolve(oasis, email)).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Resolve(account, email)).StatusCode);
        await fixture.RegisterClientAsync("oasis-shared-web", publicClient: true);
        Assert.Equal(HttpStatusCode.BadRequest, (await Resolve(account, new { email = email.email, accountId = fixture.UserId })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Resolve(account, new { email = "unknown@example.test" })).StatusCode);
        using var response = await Resolve(account, email);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(fixture.UserId, body.GetProperty("accountId").GetString());
        Assert.Equal(HttpStatusCode.OK, (await Resolve(oasis, new { accountId = fixture.UserId })).StatusCode);
    }

    [PostgresFact]
    public async Task Real_account_admin_totp_token_proves_recent_verification()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        const string client = "panda-account-admin-web";
        await fixture.RegisterClientAsync(client);
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, client, "openid offline_access");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        using var response = await browser.SendAsync(request);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("provisioning_mfa").GetBoolean());
    }

    [Fact]
    public void Target_must_be_verified_active_unlocked_and_admitted()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        var now = DateTimeOffset.UtcNow;
        var user = new PandaUser { Email = "test@example.test", Audience = AccountAudience.Public };
        bool Eligible() => ProvisioningDirectory.Eligible(user, config, now);
        Assert.False(ProvisioningDirectory.Eligible(null, config, now));
        Assert.False(Eligible());
        user.EmailConfirmed = true;
        Assert.True(Eligible());
        user.EmailActivationPending = true;
        Assert.False(Eligible());
        user.EmailActivationPending = false;
        user.LockoutEnd = now.AddHours(1);
        Assert.False(Eligible());
        user.LockoutEnd = null;
        user.Audience = AccountAudience.Platform;
        Assert.False(Eligible());
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        Assert.True(Eligible());
        user.Status = (PandaAuth.Shared.UserStatus)99;
        Assert.False(Eligible());
    }
}
