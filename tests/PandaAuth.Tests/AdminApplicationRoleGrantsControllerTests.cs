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

public sealed class AdminApplicationRoleGrantsControllerTests
{
    [Fact]
    public async Task InstanceAdministrator_GrantsAndRevokesProtectedRole_WithExactOperationProof()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var owned = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { UserName = "reviewer", EmailConfirmed = true };
        db.Users.Add(user);
        db.RegisteredApplications.Add(new() { Key = "reporting", DisplayName = "Reports", AdminUrl = "https://reports.example/admin" });
        db.RegisteredApplicationRoles.Add(new()
        {
            ApplicationKey = "reporting", RoleKey = "admin", DisplayName = "Admin", Protected = true,
        });
        db.RegisteredApplicationRoleResources.Add(new() { ApplicationKey = "reporting", RoleKey = "admin", Audience = "reports-api" });
        await db.SaveChangesAsync();
        var controller = new AdminApplicationRoleGrantsController(db, provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };

        var request = new AdminSetApplicationRoleGrantRequest("reporting", user.Id, "admin", true);
        var ct = CancellationToken.None;
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.Set(request, ct)).StatusCode);

        Task Grant(bool value) => TestGrants.AuthorizeAsync(provider, controller, "admin.applications.set-role-grant", "reporting",
            new Dictionary<string, string?>
            {
                ["subject"] = user.Id, ["roleKey"] = "admin", ["granted"] = value ? "true" : "false",
            });

        await Grant(true);
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.Set(request with { Granted = false }, ct)).StatusCode);
        await Grant(true);
        Assert.IsType<NoContentResult>(await controller.Set(request, ct));
        var roles = Assert.IsType<OkObjectResult>(await controller.List("reporting", user.Id, ct));
        Assert.Equal("admin", Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<string>>(roles.Value)));
        Assert.False(await db.UserRoles.AnyAsync(role => role.UserId == user.Id, ct));

        await Grant(false);
        Assert.IsType<NoContentResult>(await controller.Set(request with { Granted = false }, ct));
        Assert.Empty(await db.RegisteredApplicationRoleGrants.ToListAsync(ct));
        Assert.Equal(2, await db.AdminAuditLogs.CountAsync(ct));
    }
}
