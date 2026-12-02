using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AdminApplicationRolesControllerTests
{
    [Fact]
    public async Task RoleAndDelegation_KeepResourcesAndAdministratorsWithinApplication()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var owned = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.RegisteredApplications.AddRange(
            new RegisteredApplication { Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin" },
            new RegisteredApplication { Key = "billing", DisplayName = "Billing", AdminUrl = "https://billing.example/admin" });
        var candidate = new PandaUser { UserName = "operator", EmailConfirmed = true };
        db.Users.Add(candidate);
        db.RegisteredApplicationAdministrators.Add(new() { ApplicationKey = "reporting", Subject = candidate.Id });
        db.RegisteredApplicationBindings.AddRange(
            new RegisteredApplicationBinding { ApplicationKey = "reporting", Kind = "resource", Identifier = "reports-api" },
            new RegisteredApplicationBinding { ApplicationKey = "billing", Kind = "resource", Identifier = "billing-api" });
        await db.SaveChangesAsync();
        var controller = new AdminApplicationRolesController(db, provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        var ct = CancellationToken.None;

        async Task<IActionResult> Create(string app, string key, string resource, bool protectedRole = false)
        {
            await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.create-role", app,
                new Dictionary<string, string?> { ["roleKey"] = key, ["displayName"] = key, ["protected"] = protectedRole ? "true" : "false",
                    ["resources"] = System.Text.Json.JsonSerializer.Serialize(new[] { resource }) });
            return await controller.Create(new(app, key, key, protectedRole, [resource]), ct);
        }

        async Task<IActionResult> Set(string app, string key, bool allowed)
        {
            await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.set-role-delegation", app,
                new Dictionary<string, string?> { ["roleKey"] = key, ["subject"] = candidate.Id, ["allowed"] = allowed ? "true" : "false" });
            return await controller.SetDelegation(new(app, candidate.Id, key, allowed), ct);
        }

        db.RegisteredApplicationRoles.Add(new()
        {
            ApplicationKey = "reporting", RoleKey = "reviewer", DisplayName = "Reviewer", Description = "Pending binding",
        });
        await db.SaveChangesAsync();
        var resourceSetup = new AdminConfigureApplicationRoleResourcesRequest("reporting", "reviewer", ["reports-api"]);
        async Task<IActionResult> Configure(string audience)
        {
            await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.configure-role-resources", "reporting",
                new Dictionary<string, string?> { ["roleKey"] = "reviewer",
                    ["resources"] = System.Text.Json.JsonSerializer.Serialize(new[] { audience }) });
            return await controller.ConfigureResources(resourceSetup with { Resources = [audience] }, ct);
        }

        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(await Set("reporting", "reviewer", true)).StatusCode);
        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(await Configure("billing-api")).StatusCode);
        Assert.IsType<NoContentResult>(await Configure("reports-api"));
        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(await Configure("reports-api")).StatusCode);
        Assert.IsType<NoContentResult>(await Set("reporting", "reviewer", true));
        Assert.IsType<NoContentResult>(await Set("reporting", "reviewer", false));

        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(await Create("reporting", "admin", "billing-api")).StatusCode);
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await Create("reporting", "admin", "reports-api")).StatusCode);
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await Create("billing", "admin", "billing-api")).StatusCode);
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await Create("reporting", "owner", "reports-api", true)).StatusCode);

        Assert.IsType<NotFoundResult>(await Set("billing", "admin", true));
        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(await Set("reporting", "owner", true)).StatusCode);
        Assert.IsType<NoContentResult>(await Set("reporting", "admin", true));
        var listed = Assert.IsType<OkObjectResult>(await controller.ListDelegations("reporting", candidate.Id, ct));
        Assert.Equal("admin", Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<string>>(listed.Value)));
        Assert.IsType<NoContentResult>(await Set("reporting", "admin", false));
        Assert.Empty(await db.RegisteredApplicationRoleDelegations.ToListAsync(ct));
    }
}
