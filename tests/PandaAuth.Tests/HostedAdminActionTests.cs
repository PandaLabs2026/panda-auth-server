using System.Security.Claims;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedAdminActionTests
{
    [Fact]
    public void FreezeTheActionAndBindDisclosureToTheIssuerSession()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = new string('c', 43),
        }).Build();
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        var session = Guid.NewGuid().ToString("N");
        ClaimsPrincipal Principal(string claim, string subject, string sid) =>
            new(new ClaimsIdentity([new(claim, subject), new(PandaAuthClaims.SsoSessionId, sid)], "fixture"));
        var bearer = Principal("sub", "operator", session);
        var browser = Principal(ClaimTypes.NameIdentifier, "operator", session);
        var request = new HostedAdminActionRequest(MfaOperations.AdminUpdateRoles, "target",
            ["reader", "editor"], new string('A', 64), new string('b', 43));
        var ticket = Assert.IsType<string>(tickets.Issue(bearer, request));
        request.Roles![0] = "administrator";

        var frozen = Assert.IsType<HostedAdminAction>(tickets.Read(browser, ticket));
        Assert.Equal(new[] { "editor", "reader" }, frozen.Roles);
        Assert.Equal(request.TargetId, frozen.TargetId);
        Assert.Equal(request.ShellSession, frozen.ShellSession);
        Assert.Null(tickets.Read(browser, ticket + "changed"));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "other", session), ticket));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "operator", Guid.NewGuid().ToString("N")), ticket));
        Assert.Null(tickets.Issue(bearer, request with { Roles = ["editor,administrator"] }));
        Assert.Null(tickets.Issue(bearer, request with { Operation = MfaOperations.AdminRotateSecret }));
    }
}
