using System.Security.Claims;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedAdminActionTests
{
    private const string Secret = "ccccccccccccccccccccccccccccccccccccccccccc";

    [Fact]
    public void FreezeTheActionAndBindDisclosureToTheIssuerSession()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
        }).Build();
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        var session = Guid.NewGuid().ToString("N");
        ClaimsPrincipal Principal(string claim, string subject, string sid) =>
            new(new ClaimsIdentity([new(claim, subject), new(PandaAuthClaims.SsoSessionId, sid)], "fixture"));
        var bearer = Principal("sub", "operator", session);
        var browser = Principal(ClaimTypes.NameIdentifier, "operator", session);
        var request = new HostedAdminActionRequest(MfaOperations.AdminUpdateRoles, "target",
            ["reader", "editor"], new string('A', 64), new string('b', 43));
        var prepared = Assert.IsType<HostedAdminAction>(tickets.Freeze(bearer, request));
        var ticket = tickets.Seal(prepared with { Id = Guid.NewGuid() });
        request.Roles![0] = "administrator";

        var frozen = Assert.IsType<HostedAdminAction>(tickets.Read(browser, ticket));
        Assert.Equal(new[] { "editor", "reader" }, frozen.Roles);
        Assert.Equal(request.TargetId, frozen.TargetId);
        Assert.Equal(request.ShellSession, frozen.ShellSession);
        Assert.Equal("editor,reader", frozen.GrantParameters!["roles"]);
        Assert.Equal(frozen.Id, tickets.ReadForWorkspace(bearer, ticket)?.Id);
        Assert.Null(tickets.Read(browser, ticket + "changed"));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "other", session), ticket));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "operator", Guid.NewGuid().ToString("N")), ticket));
        Assert.Null(tickets.Freeze(bearer, request with { Roles = ["editor,administrator"] }));
        Assert.Null(tickets.Freeze(bearer, request with { Operation = MfaOperations.AdminRotateSecret }));
    }

    [Fact]
    public async Task RedeemOnlyOnceAndOnlyFromTheOriginalShell()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
        }).Build();
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        await using var db = new PandaAuthDbContext(new DbContextOptionsBuilder<PandaAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
        var store = new MfaChallengeStore(db, TimeProvider.System);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Request.Headers["X-Panda-Identity-Workspace"] = Secret;
        context.User = new(new ClaimsIdentity(
            [new("sub", "operator"), new(PandaAuthClaims.SsoSessionId, Guid.NewGuid().ToString("N"))], "fixture"));
        var action = Assert.IsType<HostedAdminAction>(tickets.Freeze(context.User,
            new(MfaOperations.AdminUpdateRoles, "target", ["reader"], new string('A', 64), new string('b', 43))));
        var id = Guid.NewGuid();
        var grant = Guid.NewGuid();
        var confirmation = await store.CreateAsync("admin.hosted.confirmed." + id.ToString("N"),
            "operator", Encoding.ASCII.GetBytes(grant.ToString("N")), TimeSpan.FromMinutes(5), CancellationToken.None);
        var controller = new HostedAdminActionController(tickets, store, null!, null!, null!, null!, null!)
        {
            ControllerContext = new() { HttpContext = context },
        };
        var request = new HostedAdminRedemption(tickets.Seal(action with { Id = id }), confirmation, action.ShellSession);
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(await controller.Redeem(
            request with { ShellSession = new string('B', 64) }, CancellationToken.None)).StatusCode);
        Assert.IsType<OkObjectResult>(await controller.Redeem(request, CancellationToken.None));
        Assert.Equal(409, Assert.IsType<StatusCodeResult>(await controller.Redeem(request, CancellationToken.None)).StatusCode);
    }
}
