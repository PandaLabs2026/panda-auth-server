using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AdminApplicationsControllerTests
{
    private static readonly AdminCreateApplicationRequest Request =
        new("reporting", "Reporting", "https://reports.example/admin");

    [Fact]
    public async Task RegisterDraft_RequiresExactGrant_ThenListsAndAuditsRegistration()
    {
        var (provider, _) = AdminTestHost.Create();
        await using var ownedProvider = provider;
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var controller = new AdminApplicationsController(
            db, provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        var cancellationToken = CancellationToken.None;
        var empty = Assert.IsType<OkObjectResult>(await controller.List(null, null, cancellationToken));
        Assert.Empty(Assert.IsType<AdminPageResult<AdminApplicationSummary>>(empty.Value).Items);

        await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.create", Request.Key!,
            new Dictionary<string, string?> { ["displayName"] = Request.DisplayName, ["adminUrl"] = Request.AdminUrl });
        var denied = Assert.IsType<ObjectResult>(await controller.Create(
            Request with { AdminUrl = "https://different.example/admin" }, cancellationToken));
        Assert.Equal(403, denied.StatusCode);

        // Use a fresh grant after a parameter mismatch to exercise successful registration.
        await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.create", Request.Key!,
            new Dictionary<string, string?> { ["displayName"] = Request.DisplayName, ["adminUrl"] = Request.AdminUrl });
        var created = Assert.IsType<ObjectResult>(await controller.Create(Request, cancellationToken));
        Assert.Equal(201, created.StatusCode);
        var listed = Assert.IsType<OkObjectResult>(await controller.List(1, 20, cancellationToken));
        Assert.Equal(
            new AdminApplicationSummary("reporting", "Reporting", "https://reports.example/admin", "draft"),
            Assert.Single(Assert.IsType<AdminPageResult<AdminApplicationSummary>>(listed.Value).Items));
        var audit = await db.AdminAuditLogs.SingleAsync(cancellationToken);
        Assert.Equal("application.create", audit.Action);
        Assert.Equal("reporting", audit.TargetId);

        var replay = Assert.IsType<ObjectResult>(await controller.Create(Request, cancellationToken));
        Assert.Equal(403, replay.StatusCode);
        await TestGrants.AuthorizeAsync(provider, controller, "admin.applications.create", Request.Key!,
            new Dictionary<string, string?> { ["displayName"] = Request.DisplayName, ["adminUrl"] = Request.AdminUrl });
        var duplicate = Assert.IsAssignableFrom<ObjectResult>(await controller.Create(Request, cancellationToken));
        Assert.Equal(409, duplicate.StatusCode);
        Assert.Equal(1, await db.AdminAuditLogs.CountAsync(cancellationToken));
    }

    [Theory]
    [InlineData("Bad-Key", "https://reports.example/admin")]
    [InlineData("reporting", "http://reports.example/admin")]
    [InlineData("reporting", "https://user@reports.example/admin")]
    [InlineData("reporting", "https://reports.example/admin?next=https://elsewhere.example")]
    public async Task RegisterDraft_RejectsInvalidKeyOrAdminUrl(string key, string adminUrl)
    {
        var (provider, _) = AdminTestHost.Create();
        await using var ownedProvider = provider;
        var controller = new AdminApplicationsController(
            provider.GetRequiredService<PandaAuthDbContext>(), provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(), TestGrants.Create(provider))
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        var result = Assert.IsAssignableFrom<ObjectResult>(
            await controller.Create(new(key, "Reporting", adminUrl), CancellationToken.None));
        Assert.Equal(400, result.StatusCode);
    }
}
