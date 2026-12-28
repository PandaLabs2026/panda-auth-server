using System.Net;
using System.Text.Json;
using Xunit;
using PandaAuth.Shared;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace PandaAuth.Tests;

public sealed class PostgresTheoryAttribute : TheoryAttribute
{
    public PostgresTheoryAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")))
            Skip = "Set PANDA_AUTH_TEST_POSTGRES to a disposable local PostgreSQL admin connection.";
    }
}

public sealed class AdminResourceProtocolTests
{
    [PostgresFact]
    public async Task MachineToken_EvenFromAdmittedClientAndResource_CannotAdministerHumanAccounts()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var application = (await applications.FindByClientIdAsync(PandaAuthAdminApi.ClientId))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.ClientCredentials);
            await applications.UpdateAsync(application, descriptor);
        }
        using var client = fixture.Browser();
        using var credentials = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = PandaAuthAdminApi.ClientId, ["client_secret"] = SecurityProtocolFixture.Secret,
            ["scope"] = PandaAuthAdminApi.Scope, ["grant_type"] = "client_credentials",
        });
        using var response = await client.PostAsync("/connect/token", credentials);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var payload = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Forbidden, await SecurityProtocolFixture.ReadAdminAsync(client,
            payload.RootElement.GetProperty("access_token").GetString()!));
    }

    [PostgresFact]
    public async Task OrdinaryClientAdministratorToken_CannotReadAdminApi()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync("ordinary-web");
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, "ordinary-web");
        Assert.Equal(HttpStatusCode.Forbidden, await SecurityProtocolFixture.ReadAdminAsync(browser,
            tokens.GetProperty("access_token").GetString()!));
    }

    [PostgresTheory]
    [InlineData("admin-web", "auth.admin", "panda-auth-admin-api", true, HttpStatusCode.OK)]
    [InlineData("ordinary-web", "auth.admin", "panda-auth-admin-api", true, HttpStatusCode.Forbidden)]
    [InlineData("admin-web", "auth.admin", "other-api", true, HttpStatusCode.Forbidden)]
    [InlineData("admin-web", "other.scope", "panda-auth-admin-api", true, HttpStatusCode.Forbidden)]
    [InlineData("admin-web", "auth.admin", "panda-auth-admin-api", false, HttpStatusCode.Forbidden)]
    public async Task ResourceBoundary(string clientId, string scope, string audience, bool requestScope, HttpStatusCode expected)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync(clientId, scope, audience);
        // AUTH-DELIVERY-002：admin-api 主策略要求操作者已绑定 TOTP。
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, clientId,
            "openid roles offline_access" + (requestScope ? " " + scope : ""));
        Assert.Equal(expected, await SecurityProtocolFixture.ReadAdminAsync(browser,
            tokens.GetProperty("access_token").GetString()!));
    }

    [PostgresTheory]
    [InlineData("ordinary-web", true, HttpStatusCode.Forbidden)]
    [InlineData("admin-web", false, HttpStatusCode.Forbidden)]
    [InlineData("admin-web", true, HttpStatusCode.OK)]
    public async Task RealMfaAndToken_RequireBothAdminResourceAndRoleForReadAndWrite(string clientId, bool administrator, HttpStatusCode expected)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync(clientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await fixture.EnableTotpAsync(administrator);
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, clientId, "openid roles offline_access " + PandaAuthAdminApi.Scope);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        Assert.Equal(expected, await SecurityProtocolFixture.ReadAdminAsync(browser, tokens.GetProperty("access_token").GetString()!));
        using var directory = await browser.GetAsync(PandaAuthAdminApi.UsersV2 + "?query=" + fixture.UserId);
        Assert.Equal(expected, directory.StatusCode);
        using var detail = await browser.GetAsync(PandaAuthAdminApi.UserV2(fixture.UserId));
        Assert.Equal(expected, detail.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            Assert.True(directory.Headers.CacheControl?.NoStore, "User directory must prohibit caching.");
            var listBody = await directory.Content.ReadFromJsonAsync<JsonElement>();
            var account = Assert.Single(listBody.GetProperty("items").EnumerateArray());
            Assert.Equal(fixture.UserId, account.GetProperty("id").GetString());
            Assert.False(account.TryGetProperty("userName", out _));
            Assert.False(account.TryGetProperty("nickname", out _));
            Assert.NotNull(detail.Headers.ETag);
            var detailBody = await detail.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(fixture.UserId, detailBody.GetProperty("id").GetString());
            Assert.False(detailBody.TryGetProperty("userName", out _));
        }

        using var invite = await browser.PostAsJsonAsync(PandaAuthAdminApi.UsersV2,
            new AdminCreateUserV2Request("v2-invited@example.test", "Invited user"));
        Assert.Equal(expected, invite.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            var created = await invite.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("v2-invited@example.test", created.GetProperty("email").GetString());
            Assert.Equal(2, created.EnumerateObject().Count());
            using var invited = await browser.GetAsync(PandaAuthAdminApi.UserV2(created.GetProperty("id").GetString()!));
            var invitedBody = await invited.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("Invited user", invitedBody.GetProperty("displayName").GetString());
            Assert.False(invitedBody.GetProperty("emailConfirmed").GetBoolean());
            var destination = PandaAuthAdminApi.UserDeactivateV2(created.GetProperty("id").GetString()!);
            using var legacyConfirmation = await browser.PostAsJsonAsync(destination, new { confirmUserName = "v2-invited@example.test" });
            Assert.Equal(HttpStatusCode.BadRequest, legacyConfirmation.StatusCode);
            using var requiresGrant = await browser.PostAsJsonAsync(destination,
                new AdminDeactivateV2Request(created.GetProperty("id").GetString()!));
            Assert.Equal(HttpStatusCode.Forbidden, requiresGrant.StatusCode);
            Assert.True(requiresGrant.Headers.Contains("X-Panda-Mfa-Grant-Required"));
        }

        using var write = await browser.PostAsJsonAsync(PandaAuthAdminApi.Users,
            new AdminCreateUserRequest("resource-created", "resource-created@example.test", null, "Created!Password123", false));
        Assert.Equal(expected, write.StatusCode);
    }
}
