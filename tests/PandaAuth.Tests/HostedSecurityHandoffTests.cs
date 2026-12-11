using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedSecurityHandoffTests
{
    [Fact]
    public async Task HostedSecurityRequiresTheRegisteredClientAndExactBrowserSession()
    {
        const string clientId = "fixture-account-web";
        const string subject = "fixture-subject";
        const string state = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string destination = "https://fixture.example.test/me/security";
        var sid = Guid.NewGuid().ToString("N");
        var service = new HostedSecurityHandoff(new EphemeralDataProtectionProvider(), Options.Create(new ProfileOptions
        {
            HostedSecurityClientId = clientId,
            HostedSecurityReturnUri = destination,
        }));
        var token = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new(OpenIddictConstants.Claims.Subject, subject),
            new(PandaAuthClaims.SsoSessionId, sid),
        ], "fixture-bearer"));

        token.SetPresenters("unregistered-client");
        Assert.Null(service.Issue(token, state));
        token.SetPresenters(clientId);
        Assert.Null(service.Issue(token, "invalid+state"));
        var ticket = Assert.IsType<HostedSecurityTicket>(service.Issue(token, state)).Ticket;

        async Task Verify(string? browserTicket, ClaimsPrincipal? publicSession, bool accepted)
        {
            await using var provider = new ServiceCollection().AddSingleton<IAuthenticationService>(
                new BrowserSessions(BrowserSubject("different-subject", sid), publicSession)).BuildServiceProvider();
            var context = new DefaultHttpContext { RequestServices = provider };
            if (browserTicket is not null) context.Request.Headers[PandaAuthProfileApi.HostedSecurityTicketHeader] = browserTicket;
            var reached = false;
            await service.BindBrowserAsync(context, request =>
            {
                reached = true;
                Assert.Equal(subject, request.User.FindFirstValue(ClaimTypes.NameIdentifier));
                var binding = HostedSecurityHandoff.Current(request);
                Assert.Equal(LoginSessionService.PublicScheme, binding.Scheme);
                Assert.Equal(destination + "#state=" + state, binding.Location);
                return Task.CompletedTask;
            });
            Assert.Equal(accepted, reached);
            if (!accepted) Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
        }

        await Verify(null, BrowserSubject(subject, sid), false);
        await Verify(ticket + "x", BrowserSubject(subject, sid), false);
        await Verify(ticket, BrowserSubject(subject, Guid.NewGuid().ToString("N")), false);
        await Verify(ticket, BrowserSubject(subject, sid), true);
    }

    private static ClaimsPrincipal BrowserSubject(string subject, string sid) =>
        new(new ClaimsIdentity(
        [
            new(ClaimTypes.NameIdentifier, subject),
            new(PandaAuthClaims.SsoSessionId, sid),
        ], "fixture-cookie"));

    private sealed class BrowserSessions(ClaimsPrincipal platform, ClaimsPrincipal? publicSession) : IAuthenticationService
    {
        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme)
        {
            var principal = scheme == LoginSessionService.Scheme ? platform : publicSession;
            return Task.FromResult(principal is null
                ? AuthenticateResult.NoResult()
                : AuthenticateResult.Success(new AuthenticationTicket(principal, scheme!)));
        }

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties) => throw new NotSupportedException();
        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
    }
}
