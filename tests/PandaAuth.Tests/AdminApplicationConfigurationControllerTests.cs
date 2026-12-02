using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AdminApplicationConfigurationControllerTests
{
    [Fact]
    public async Task Enable_RequiresCurrentClientAndAdministrator_ThenSupportsDisableAndRevocation()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var owned = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var clients = provider.GetRequiredService<IOpenIddictApplicationManager>();
        var controller = new AdminApplicationConfigurationController(db, clients,
            provider.GetRequiredService<IOpenIddictScopeManager>(), provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        const string key = "reporting";
        var ct = CancellationToken.None;
        var app = new RegisteredApplication { Key = key, DisplayName = "Reporting", AdminUrl = "https://reports.example/admin" };
        var candidate = new PandaUser { UserName = "application-owner", EmailConfirmed = true };
        db.RegisteredApplications.Add(app);
        db.Users.Add(candidate);
        await db.SaveChangesAsync(ct);

        Task GrantState(string status) => TestGrants.AuthorizeAsync(provider, controller, "admin.applications.change-status", key,
            new Dictionary<string, string?> { ["status"] = status });
        Task GrantAdmin(string action) => TestGrants.AuthorizeAsync(provider, controller, action, key,
            new Dictionary<string, string?> { ["subject"] = candidate.Id });

        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.SetStatus(new(key, "enabled"), ct)).StatusCode);
        await GrantAdmin("admin.applications.assign-administrator");
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await controller.AssignAdministrator(new(key, candidate.Id), ct)).StatusCode);
        await GrantState("enabled");
        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(await controller.SetStatus(new(key, "enabled"), ct)).StatusCode);

        var client = await clients.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = "reports-web", ClientType = OpenIddictConstants.ClientTypes.Public,
        });
        db.RegisteredApplicationBindings.Add(new RegisteredApplicationBinding
        {
            ApplicationKey = key, Kind = RegisteredApplicationBinding.Client,
            Identifier = "reports-web", ClientRecordId = await clients.GetIdAsync(client, ct),
        });
        await db.SaveChangesAsync(ct);
        await GrantState("enabled");
        Assert.IsType<OkObjectResult>(await controller.SetStatus(new(key, "enabled"), ct));
        Assert.Equal("enabled", app.Status);

        await GrantAdmin("admin.applications.revoke-administrator");
        Assert.IsType<NoContentResult>(await controller.RevokeAdministrator(new(key, candidate.Id), ct));
        Assert.Empty(await db.RegisteredApplicationAdministrators.ToListAsync(ct));
        await GrantState("disabled");
        Assert.IsType<OkObjectResult>(await controller.SetStatus(new(key, "disabled"), ct));
        Assert.Equal("disabled", app.Status);

        await GrantState("enabled");
        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(await controller.SetStatus(new(key, "enabled"), ct)).StatusCode);
        Assert.Equal(4, await db.AdminAuditLogs.CountAsync(ct));
    }
}
