using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class ApplicationDelegationProtocolTests
{
    [PostgresFact]
    public async Task DelegatedHuman_ChangesOnlyAdmittedRole_AndExistingTokenLosesRevokedDelegation()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await fixture.RegisterClientAsync(PandaAuthApplicationDelegationApi.ClientId,
            PandaAuthApplicationDelegationApi.Scope, PandaAuthApplicationDelegationApi.Audience);
        await fixture.RegisterClientAsync("other-web", PandaAuthApplicationDelegationApi.Scope, PandaAuthApplicationDelegationApi.Audience);
        await fixture.EnableTotpAsync(administrator: false);

        var recipient = new PandaUser
        {
            UserName = "report-recipient", NormalizedUserName = "REPORT-RECIPIENT",
            EmailConfirmed = true,
        };
        await using (var db = fixture.Context())
        {
            db.Users.Add(recipient);
            db.RegisteredApplications.AddRange(
                new() { Key = "reporting", DisplayName = "Reports", AdminUrl = "https://reports.example/admin",
                    Status = RegisteredApplication.EnabledStatus },
                new() { Key = "billing", DisplayName = "Billing", AdminUrl = "https://billing.example/admin" });
            db.RegisteredApplicationAdministrators.Add(new() { ApplicationKey = "reporting", Subject = fixture.UserId });
            db.RegisteredApplicationRoles.AddRange(
                new() { ApplicationKey = "reporting", RoleKey = "viewer", DisplayName = "Viewer" },
                new() { ApplicationKey = "reporting", RoleKey = "owner", DisplayName = "Owner", Protected = true });
            db.RegisteredApplicationBindings.Add(new()
            {
                ApplicationKey = "reporting", Kind = RegisteredApplicationBinding.Resource, Identifier = "reports-api",
            });
            db.RegisteredApplicationRoleResources.Add(new()
            {
                ApplicationKey = "reporting", RoleKey = "viewer", Audience = "reports-api",
            });
            db.RegisteredApplicationRoleDelegations.Add(new()
            {
                ApplicationKey = "reporting", Subject = fixture.UserId, RoleKey = "viewer",
            });
            await db.SaveChangesAsync();
        }

        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, PandaAuthApplicationDelegationApi.ClientId,
            "openid offline_access " + PandaAuthApplicationDelegationApi.Scope);
        var accessToken = tokens.GetProperty("access_token").GetString()!;
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        Assert.Equal(HttpStatusCode.Forbidden, await SecurityProtocolFixture.ReadAdminAsync(browser, accessToken));

        using var session = await browser.GetAsync(PandaAuthApplicationDelegationApi.Session + "?applicationKey=reporting");
        Assert.Equal(HttpStatusCode.OK, session.StatusCode);
        using var content = JsonDocument.Parse(await session.Content.ReadAsStringAsync());
        Assert.Equal("viewer", Assert.Single(content.RootElement.GetProperty("roles").EnumerateArray()).GetProperty("roleKey").GetString());
        using var other = await browser.GetAsync(PandaAuthApplicationDelegationApi.Session + "?applicationKey=billing");
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);
        var definition = new ApplicationDelegationRoleDefinitionRequest("reporting", "reviewer", "Reviewer", "Reviews reports");
        using var createChallenge = await browser.PostAsJsonAsync(PandaAuthApplicationDelegationApi.RoleDefinitions, definition);
        Assert.Equal(HttpStatusCode.Forbidden, createChallenge.StatusCode);
        Assert.Equal("true", Assert.Single(createChallenge.Headers.GetValues("X-Panda-Mfa-Grant-Required")));
        using var crossApplication = await browser.PostAsJsonAsync(PandaAuthApplicationDelegationApi.RoleDefinitions, definition with { ApplicationKey = "billing" });
        Assert.Equal(HttpStatusCode.Forbidden, crossApplication.StatusCode);
        Assert.False(crossApplication.Headers.Contains("X-Panda-Mfa-Grant-Required"));
        using var protectedEdit = await browser.PatchAsJsonAsync(PandaAuthApplicationDelegationApi.RoleDefinitions, definition with { RoleKey = "owner" });
        Assert.Equal(HttpStatusCode.Forbidden, protectedEdit.StatusCode);
        Assert.False(protectedEdit.Headers.Contains("X-Panda-Mfa-Grant-Required"));

        async Task<HttpResponseMessage> SaveDefinition(HttpMethod method, string operation, ApplicationDelegationRoleDefinitionRequest input)
        {
            await using (var db = fixture.Context())
            {
                var factor = await db.TotpFactors.SingleAsync(item => item.UserId == fixture.UserId);
                factor.LastAcceptedTimeStep = null;
                await db.SaveChangesAsync();
            }
            using var requestForProof = new HttpRequestMessage(method, PandaAuthApplicationDelegationApi.RoleDefinitions)
            {
                Content = JsonContent.Create(input),
            };
            using var required = await browser.SendAsync(requestForProof);
            Assert.Equal("true", Assert.Single(required.Headers.GetValues("X-Panda-Mfa-Grant-Required")));
            using var challenge = JsonDocument.Parse(await required.Content.ReadAsStringAsync());
            Assert.Equal(operation, challenge.RootElement.GetProperty("operation").GetString());
            var parameters = challenge.RootElement.GetProperty("parameters");
            Assert.Equal(input.Description, parameters.GetProperty("description").GetString());
            using var issued = await browser.PostAsJsonAsync(PandaAuthApplicationDelegationApi.MfaGrants, new
            {
                operation,
                targetId = input.ApplicationKey,
                parameters,
                totpCode = fixture.CurrentTotpCode(),
                currentPassword = fixture.AdminPassword,
            });
            Assert.Equal(HttpStatusCode.OK, issued.StatusCode);
            using var grant = JsonDocument.Parse(await issued.Content.ReadAsStringAsync());
            using var request = new HttpRequestMessage(method, PandaAuthApplicationDelegationApi.RoleDefinitions)
            {
                Content = JsonContent.Create(input),
            };
            request.Headers.Add("X-Panda-Mfa-Grant", grant.RootElement.GetProperty("grantId").GetString());
            return await browser.SendAsync(request);
        }

        using var created = await SaveDefinition(HttpMethod.Post, PandaAuthApplicationDelegationApi.CreateRoleOperation, definition);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        using var provisionallyGranted = await browser.PutAsJsonAsync(PandaAuthApplicationDelegationApi.RoleGrants,
            new AdminSetApplicationRoleGrantRequest("reporting", recipient.Id, "reviewer", true));
        Assert.Equal(HttpStatusCode.Forbidden, provisionallyGranted.StatusCode);
        using var edited = await SaveDefinition(HttpMethod.Patch, PandaAuthApplicationDelegationApi.EditRoleOperation,
            definition with { DisplayName = "Report reviewer", Description = null });
        Assert.Equal(HttpStatusCode.NoContent, edited.StatusCode);
        using var afterEdit = await browser.GetAsync(PandaAuthApplicationDelegationApi.Session + "?applicationKey=reporting");
        var catalog = await afterEdit.Content.ReadFromJsonAsync<ApplicationDelegationSession>();
        var ordinary = Assert.Single(catalog!.OrdinaryRoles!, role => role.RoleKey == "reviewer");
        Assert.Equal("Report reviewer", ordinary.DisplayName);
        Assert.Null(ordinary.Description);
        Assert.False(ordinary.ResourcesConfigured);
        Assert.DoesNotContain(catalog.OrdinaryRoles!, role => role.RoleKey == "owner");
        using var lookup = await browser.GetAsync(PandaAuthApplicationDelegationApi.Account + "?applicationKey=reporting&query=report-recipient");
        Assert.Equal(HttpStatusCode.OK, lookup.StatusCode);
        using var found = JsonDocument.Parse(await lookup.Content.ReadAsStringAsync());
        Assert.Equal(recipient.Id, found.RootElement.GetProperty("subject").GetString());
        using var partial = await browser.GetAsync(PandaAuthApplicationDelegationApi.Account + "?applicationKey=reporting&query=report");
        Assert.Equal(HttpStatusCode.NotFound, partial.StatusCode);

        using var denied = await browser.PutAsJsonAsync(PandaAuthApplicationDelegationApi.RoleGrants,
            new AdminSetApplicationRoleGrantRequest("reporting", recipient.Id, "owner", true));
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        using var self = await browser.PutAsJsonAsync(PandaAuthApplicationDelegationApi.RoleGrants,
            new AdminSetApplicationRoleGrantRequest("reporting", fixture.UserId, "viewer", true));
        Assert.Equal(HttpStatusCode.Forbidden, self.StatusCode);
        var change = new AdminSetApplicationRoleGrantRequest("reporting", recipient.Id, "viewer", true);
        using var missingProof = await browser.PutAsJsonAsync(PandaAuthApplicationDelegationApi.RoleGrants, change);
        Assert.Equal(HttpStatusCode.Forbidden, missingProof.StatusCode);
        Assert.Equal("true", Assert.Single(missingProof.Headers.GetValues("X-Panda-Mfa-Grant-Required")));

        // Only the isolated fixture clears the login TOTP attempt to use a fresh operation proof.
        await using (var db = fixture.Context())
        {
            var factor = await db.TotpFactors.SingleAsync(item => item.UserId == fixture.UserId);
            factor.LastAcceptedTimeStep = null;
            await db.SaveChangesAsync();
        }

        using var issue = await browser.PostAsJsonAsync(PandaAuthApplicationDelegationApi.MfaGrants, new
        {
            operation = "application-delegation.role-grant",
            targetId = "reporting",
            parameters = new Dictionary<string, string> { ["subject"] = recipient.Id, ["roleKey"] = "viewer", ["granted"] = "true" },
            totpCode = fixture.CurrentTotpCode(),
            currentPassword = fixture.AdminPassword,
        });
        Assert.Equal(HttpStatusCode.OK, issue.StatusCode);
        using var proof = JsonDocument.Parse(await issue.Content.ReadAsStringAsync());
        using var write = new HttpRequestMessage(HttpMethod.Put, PandaAuthApplicationDelegationApi.RoleGrants)
        {
            Content = JsonContent.Create(change),
        };
        write.Headers.Add("X-Panda-Mfa-Grant", proof.RootElement.GetProperty("grantId").GetString());
        using var changed = await browser.SendAsync(write);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);

        await using (var db = fixture.Context())
        {
            var factor = await db.TotpFactors.SingleAsync(item => item.UserId == fixture.UserId);
            factor.LastAcceptedTimeStep = null;
            await db.SaveChangesAsync();
        }
        using var otherClient = fixture.Browser();
        var unrelated = await fixture.IssueAsync(otherClient, "other-web", "openid " + PandaAuthApplicationDelegationApi.Scope);
        otherClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", unrelated.GetProperty("access_token").GetString());
        using var wrongPresenter = await otherClient.GetAsync(PandaAuthApplicationDelegationApi.Session + "?applicationKey=reporting");
        Assert.Equal(HttpStatusCode.Forbidden, wrongPresenter.StatusCode);

        await using (var db = fixture.Context())
        {
            var reporting = await db.RegisteredApplications.SingleAsync(app => app.Key == "reporting");
            reporting.Status = RegisteredApplication.DisabledStatus;
            reporting.Revision = Guid.NewGuid();
            await db.SaveChangesAsync();
        }
        using var disabled = await browser.PutAsJsonAsync(PandaAuthApplicationDelegationApi.RoleGrants, change with { Granted = false });
        Assert.Equal(HttpStatusCode.Forbidden, disabled.StatusCode);
        Assert.False(disabled.Headers.Contains("X-Panda-Mfa-Grant-Required"));

        using var disabledDefinition = await browser.PatchAsJsonAsync(PandaAuthApplicationDelegationApi.RoleDefinitions, definition);
        Assert.Equal(HttpStatusCode.Forbidden, disabledDefinition.StatusCode);
        Assert.False(disabledDefinition.Headers.Contains("X-Panda-Mfa-Grant-Required"));

        await using (var db = fixture.Context())
        {
            Assert.Equal(recipient.Id, (await db.RegisteredApplicationRoleGrants.SingleAsync()).Subject);
            Assert.True(await db.AdminAuditLogs.AnyAsync(entry =>
                entry.Action == AdminAuditAction.ApplicationCreateRole && entry.ActorUserId == fixture.UserId));
            Assert.True(await db.AdminAuditLogs.AnyAsync(entry =>
                entry.Action == AdminAuditAction.ApplicationEditRole && entry.ActorUserId == fixture.UserId));
            db.RegisteredApplicationAdministrators.Remove(await db.RegisteredApplicationAdministrators.SingleAsync());
            await db.SaveChangesAsync();
        }
        using var lostAccess = await browser.GetAsync(PandaAuthApplicationDelegationApi.Session + "?applicationKey=reporting");
        Assert.Equal(HttpStatusCode.Forbidden, lostAccess.StatusCode);
    }
}
