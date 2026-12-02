using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class ApplicationRoleProtocolTests
{
    [PostgresFact]
    public async Task HumanAccessToken_ProjectsBoundApplicationRole_AndRefreshDropsRevokedRole()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync("reporting-web", "reports.read", "reports-api");
        await fixture.RegisterClientAsync("other-web", "reports.read", "reports-api");
        await fixture.RegisterClientAsync("reports-api");
        using (var services = fixture.Host.Services.CreateScope())
        {
            var manager = services.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var introspector = (await manager.FindByClientIdAsync("reports-api"))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await manager.PopulateAsync(descriptor, introspector);
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
            await manager.UpdateAsync(introspector, descriptor);

            var web = (await manager.FindByClientIdAsync("reporting-web"))!;
            var scopes = services.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = "extra.read", Resources = { "extra-api" } });
            var webDescriptor = new OpenIddictApplicationDescriptor();
            await manager.PopulateAsync(webDescriptor, web);
            webDescriptor.Permissions.Add(Permissions.Prefixes.Scope + "extra.read");
            webDescriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
            webDescriptor.SetAccessTokenLifetime(TimeSpan.FromMinutes(20));
            await manager.UpdateAsync(web, webDescriptor);
            await using var db = fixture.Context();
            db.RegisteredApplications.Add(new RegisteredApplication
            {
                Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin",
                Status = RegisteredApplication.EnabledStatus,
            });
            db.RegisteredApplicationBindings.AddRange(
                new() { ApplicationKey = "reporting", Kind = "client", Identifier = "reporting-web", ClientRecordId = await manager.GetIdAsync(web) },
                new() { ApplicationKey = "reporting", Kind = "resource", Identifier = "reports-api" });
            var role = new RegisteredApplicationRole { ApplicationKey = "reporting", RoleKey = "admin", DisplayName = "Admin" };
            role.Resources.Add(new() { ApplicationKey = "reporting", RoleKey = "admin", Audience = "reports-api" });
            db.RegisteredApplicationRoles.Add(role);
            db.RegisteredApplicationRoleGrants.Add(new() { ApplicationKey = "reporting", RoleKey = "admin", Subject = fixture.UserId });
            db.UserClaims.Add(new PandaUserClaim
            {
                UserId = fixture.UserId, ClaimType = PandaAuthClaims.ApplicationRole, ClaimValue = "reporting/forged", Scope = Scopes.Roles,
            });
            await db.SaveChangesAsync();
        }

        using var browser = fixture.Browser();
        var issued = await fixture.IssueAsync(browser, "reporting-web", "openid roles offline_access reports.read");
        var idToken = new JsonWebToken(issued.GetProperty("id_token").GetString()!);
        Assert.DoesNotContain(idToken.Claims, claim => claim.Type == PandaAuthClaims.ApplicationRole);
        Assert.InRange(issued.GetProperty("expires_in").GetInt32(), 1, 600);
        var access = await IntrospectAsync(browser, issued.GetProperty("access_token").GetString()!);
        Assert.Equal("reporting/admin", access.GetProperty(PandaAuthClaims.ApplicationRole).GetString());
        using var otherBrowser = fixture.Browser();
        var other = await fixture.IssueAsync(otherBrowser, "other-web", "openid roles reports.read");
        Assert.False((await IntrospectAsync(otherBrowser, other.GetProperty("access_token").GetString()!))
            .TryGetProperty(PandaAuthClaims.ApplicationRole, out _));

        using var mixedBrowser = fixture.Browser();
        var mixed = await fixture.IssueAsync(mixedBrowser, "reporting-web", "openid roles reports.read extra.read");
        Assert.False((await IntrospectAsync(mixedBrowser, mixed.GetProperty("access_token").GetString()!))
            .TryGetProperty(PandaAuthClaims.ApplicationRole, out _));
        using var credentials = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "reporting-web", ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = GrantTypes.ClientCredentials, ["scope"] = "reports.read roles",
        });
        using var machine = await browser.PostAsync("/connect/token", credentials);
        Assert.Equal(HttpStatusCode.OK, machine.StatusCode);
        using var machineBody = JsonDocument.Parse(await machine.Content.ReadAsStringAsync());
        Assert.False((await IntrospectAsync(browser, machineBody.RootElement.GetProperty("access_token").GetString()!))
            .TryGetProperty(PandaAuthClaims.ApplicationRole, out _));

        using var narrowedBrowser = fixture.Browser();
        var beforeNarrowing = await fixture.IssueAsync(narrowedBrowser, "reporting-web", "openid roles offline_access reports.read");
        using var narrow = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "reporting-web", ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = GrantTypes.RefreshToken, ["refresh_token"] = beforeNarrowing.GetProperty("refresh_token").GetString()!,
            ["scope"] = "openid roles",
        });
        using var narrowed = await narrowedBrowser.PostAsync("/connect/token", narrow);
        Assert.Equal(HttpStatusCode.OK, narrowed.StatusCode);
        using var narrowBody = JsonDocument.Parse(await narrowed.Content.ReadAsStringAsync());
        Assert.False((await IntrospectAsync(narrowedBrowser, narrowBody.RootElement.GetProperty("access_token").GetString()!, requireActive: false))
            .TryGetProperty(PandaAuthClaims.ApplicationRole, out _));

        await using (var db = fixture.Context())
        {
            db.RegisteredApplicationRoleGrants.Remove(await db.RegisteredApplicationRoleGrants.SingleAsync());
            await db.SaveChangesAsync();
        }
        using var refresh = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "reporting-web", ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = GrantTypes.RefreshToken, ["refresh_token"] = issued.GetProperty("refresh_token").GetString()!,
        });
        using var refreshed = await browser.PostAsync("/connect/token", refresh);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        using var body = JsonDocument.Parse(await refreshed.Content.ReadAsStringAsync());
        Assert.False((await IntrospectAsync(browser, body.RootElement.GetProperty("access_token").GetString()!))
            .TryGetProperty(PandaAuthClaims.ApplicationRole, out _));
    }

    private static async Task<JsonElement> IntrospectAsync(HttpClient browser, string accessToken, bool requireActive = true)
    {
        using var request = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "reports-api", ["client_secret"] = SecurityProtocolFixture.Secret, ["token"] = accessToken,
        });
        using var response = await browser.PostAsync("/connect/introspect", request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        if (requireActive) Assert.True(json.RootElement.GetProperty("active").GetBoolean());
        return json.RootElement.Clone();
    }
}
