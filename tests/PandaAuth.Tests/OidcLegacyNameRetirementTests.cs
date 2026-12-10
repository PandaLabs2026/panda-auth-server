using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Server;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class OidcLegacyNameRetirementTests
{
    [PostgresFact]
    public async Task Existing_grants_refresh_without_the_legacy_name_and_retain_identity_and_access()
    {
        const string client = "display-name-review";
        const string scope = "review.read";
        const string audience = "review-api";
        const string scopes = "openid profile roles offline_access review.read";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.PostConfigure<OpenIddictServerOptions>(options => options.DisableAccessTokenEncryption = true),
            new Dictionary<string, string> { ["Profile:AccountPresentationClients"] = client });
        await fixture.RegisterClientAsync(client, scope, audience);
        await using (var db = fixture.Context())
        {
            db.UserProfiles.Add(new UserProfile
            {
                UserId = fixture.UserId, DisplayName = "Saved account name", Revision = new string('a', 32),
            });
            await db.SaveChangesAsync();
        }
        using var browser = fixture.Browser();
        var legacy = await fixture.IssueAsync(browser, client, scopes);
        AssertTokens(legacy, fixture.UserId, client, audience, hasLegacyName: true);

        fixture.Host.Services.GetRequiredService<IConfiguration>()[AuthorizationController.SuppressLegacyNameKey] = "true";
        await AssertUserinfoAsync(browser, legacy, fixture.UserId);

        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = client,
            ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = legacy.GetProperty("refresh_token").GetString()!,
        });
        using var response = await browser.PostAsync("/connect/token", form);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        AssertTokens(payload.RootElement, fixture.UserId, client, audience, hasLegacyName: false);
        await AssertUserinfoAsync(browser, payload.RootElement, fixture.UserId);
    }

    private static void AssertTokens(JsonElement tokens, string subject, string client, string audience, bool hasLegacyName)
    {
        var identity = new JsonWebToken(tokens.GetProperty("id_token").GetString());
        var access = new JsonWebToken(tokens.GetProperty("access_token").GetString());
        Assert.Equal(subject, identity.Subject);
        Assert.Equal(subject, access.Subject);
        Assert.Equal("http://localhost/", identity.Issuer);
        Assert.Equal(identity.Issuer, access.Issuer);
        Assert.Equal(client, Assert.Single(identity.Audiences));
        Assert.Equal(audience, Assert.Single(access.Audiences));
        Assert.Contains(access.Claims, claim => claim.Type == "role" && claim.Value == PandaAuthRoles.Admin);
        Assert.Contains(access.Claims, claim => claim.Type == "scope" && claim.Value.Split(' ').Contains("review.read"));
        foreach (var token in new[] { identity, access })
        {
            Assert.Equal(hasLegacyName ? "security-admin" : null, token.Claims.SingleOrDefault(claim => claim.Type == "name")?.Value);
            Assert.DoesNotContain(token.Claims, claim => claim.Type is "email" or "display_name");
        }
    }

    private static async Task AssertUserinfoAsync(HttpClient browser, JsonElement tokens, string subject)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(subject, payload.RootElement.GetProperty("sub").GetString());
        Assert.Equal("Saved account name", payload.RootElement.GetProperty(PandaAuthClaims.DisplayName).GetString());
        Assert.Contains(payload.RootElement.GetProperty("role").EnumerateArray(), role => role.GetString() == PandaAuthRoles.Admin);
        Assert.False(payload.RootElement.TryGetProperty("name", out _));
        Assert.False(payload.RootElement.TryGetProperty("email", out _));
    }
}
