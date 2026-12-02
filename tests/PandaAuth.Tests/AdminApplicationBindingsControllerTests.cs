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

public sealed class AdminApplicationBindingsControllerTests
{
    [Fact]
    public async Task Bind_ResolvesRegisteredResource_AndPreventsOwnershipTransfer()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var owned = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.RegisteredApplications.AddRange(
            new RegisteredApplication { Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin" },
            new RegisteredApplication { Key = "billing", DisplayName = "Billing", AdminUrl = "https://billing.example/admin" });
        await db.SaveChangesAsync();
        var scopes = provider.GetRequiredService<IOpenIddictScopeManager>();
        await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = "reports.read", Resources = { "reports-api" } });
        var controller = new AdminApplicationBindingsController(db,
            provider.GetRequiredService<IOpenIddictApplicationManager>(), scopes,
            provider.GetRequiredService<AdminAuditWriter>(), provider.GetRequiredService<SecurityEventWriter>(),
            TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        var ct = CancellationToken.None;
        var request = new AdminChangeApplicationBindingRequest("reporting", "resource", "reports-api");
        var denied = Assert.IsAssignableFrom<ObjectResult>(await controller.Bind(request, ct));
        Assert.Equal(403, denied.StatusCode);

        async Task Grant(string operation, string key, string kind, string identifier)
            => await TestGrants.AuthorizeAsync(provider, controller, operation, key,
                new Dictionary<string, string?> { ["kind"] = kind, ["identifier"] = identifier });

        await Grant("admin.applications.bind", "reporting", "resource", "reports-api");
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await controller.Bind(request, ct)).StatusCode);
        var listed = Assert.IsType<OkObjectResult>(await controller.List("reporting", ct));
        Assert.Equal(new AdminApplicationBinding("resource", "reports-api"),
            Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<AdminApplicationBinding>>(listed.Value)));

        await Grant("admin.applications.bind", "billing", "resource", "reports-api");
        Assert.Equal(409, Assert.IsAssignableFrom<ObjectResult>(
            await controller.Bind(request with { ApplicationKey = "billing" }, ct)).StatusCode);

        await Grant("admin.applications.unbind", "billing", "resource", "reports-api");
        Assert.IsType<NotFoundResult>(await controller.Unbind(request with { ApplicationKey = "billing" }, ct));
        await Grant("admin.applications.unbind", "reporting", "resource", "reports-api");
        Assert.IsType<NoContentResult>(await controller.Unbind(request, ct));
        Assert.Equal(new[] { "application.bind", "application.unbind" },
            await db.AdminAuditLogs.OrderBy(entry => entry.Id).Select(entry => entry.Action).ToArrayAsync());
    }

    [Fact]
    public async Task Bind_RejectsUnknownAndSystemIdentifiers_AndStoresExactClientRecord()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var owned = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.RegisteredApplications.Add(new RegisteredApplication
        {
            Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin",
        });
        await db.SaveChangesAsync();

        var clients = provider.GetRequiredService<IOpenIddictApplicationManager>();
        var client = await clients.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = "reports-web", ClientType = OpenIddictConstants.ClientTypes.Public,
        });
        var controller = new AdminApplicationBindingsController(db, clients, provider.GetRequiredService<IOpenIddictScopeManager>(),
            provider.GetRequiredService<AdminAuditWriter>(), provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        async Task<IActionResult> Bind(string kind, string identifier)
        {
            await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.bind", "reporting",
                new Dictionary<string, string?> { ["kind"] = kind, ["identifier"] = identifier });
            return await controller.Bind(new("reporting", kind, identifier), CancellationToken.None);
        }

        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(await Bind("client", PandaAuthAdminApi.ClientId)).StatusCode);
        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(await Bind("resource", PandaAuthAdminApi.Audience)).StatusCode);
        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(await Bind("resource", "unknown-api")).StatusCode);
        Assert.Equal(201, Assert.IsAssignableFrom<ObjectResult>(await Bind("client", "reports-web")).StatusCode);
        var stored = await db.RegisteredApplicationBindings.SingleAsync();
        Assert.Equal(await clients.GetIdAsync(client), stored.ClientRecordId);
        Assert.Equal("reports-web", stored.Identifier);
    }
}
