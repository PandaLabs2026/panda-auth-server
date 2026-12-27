using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Features.SessionState;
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
using PandaAuth.Server.Infrastructure.Security.Mfa;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedSecurityHandoffTests
{
    [PostgresFact]
    public async Task FirstAuthenticatorConfirmationWithoutValidProofReturnsForbiddenWithoutRedirecting()
    {
        const string client = "fixture-account-web";
        var issuer = new Uri("https://issuer.example.test/");
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer.GetLeftPart(UriPartial.Authority),
            ["Auth:HttpsRequired"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            ["Profile:HostedSecurityClientId"] = client,
            ["Profile:HostedSecurityReturnUri"] = "https://account.example.test/me/security",
        });
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<PandaAuthDbContext>();
        var user = await db.Users.SingleAsync(u => u.Id == fixture.UserId);
        Assert.True((await services.GetRequiredService<UserService>().RemoveFromRoleAsync(user, PandaAuthRoles.Admin)).Succeeded);
        user.Audience = AccountAudience.Public;
        await db.SaveChangesAsync();
        var login = new DefaultHttpContext { RequestServices = services };
        login.Request.Scheme = issuer.Scheme;
        login.Request.Host = new HostString(issuer.Host);
        await services.GetRequiredService<LoginSessionService>().SignInAsync(login, user, false, emailLogin: true);
        var cookie = login.Response.Headers.SetCookie.Single()!.Split(';')[0];
        await using var read = fixture.Host.Services.CreateAsyncScope();
        var request = new DefaultHttpContext { RequestServices = read.ServiceProvider };
        request.Request.Scheme = issuer.Scheme;
        request.Request.Host = login.Request.Host;
        request.Request.Headers.Cookie = cookie;
        var session = await request.AuthenticateAsync(LoginSessionService.PublicScheme);
        Assert.True(session.Succeeded);
        var bearer = new ClaimsPrincipal(new ClaimsIdentity([
            new(OpenIddictConstants.Claims.Subject, user.Id),
            new(PandaAuthClaims.SsoSessionId, session.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId)!)
        ], "fixture-bearer"));
        bearer.SetPresenters(client);
        var ticket = services.GetRequiredService<HostedSecurityHandoff>().Issue(bearer, new string('a', 43))!;
        using var browser = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = issuer, AllowAutoRedirect = false, HandleCookies = true,
        });
        browser.DefaultRequestHeaders.Add("Cookie", cookie);
        browser.DefaultRequestHeaders.Add(PandaAuthProfileApi.HostedSecurityTicketHeader, ticket.Ticket);
        using var csrf = await browser.GetAsync(PandaAuthProfileApi.HostedSecurityMfa + "/antiforgery");
        Assert.Equal(HttpStatusCode.OK, csrf.StatusCode);
        var token = (await csrf.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
        browser.DefaultRequestHeaders.Add("RequestVerificationToken", token);
        foreach (var proof in new string?[] { null, "invalid" })
        {
            using var result = await browser.PostAsJsonAsync(PandaAuthProfileApi.HostedSecurityMfa + "/totp/confirm",
                new ConfirmTotpRequest { FactorId = Guid.NewGuid(), EnrollmentProof = proof });
            Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
            Assert.Null(result.Headers.Location);
        }
        Assert.False(await db.TotpFactors.AnyAsync(f => f.UserId == user.Id && f.ConfirmedAt != null));
    }

    [PostgresTheory]
    [InlineData(false, true, false)]
    [InlineData(true, true, true)]
    [InlineData(false, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, false, "expired")]
    [InlineData(false, true, false, "changed")]
    public async Task DeviceConfirmationIsBoundAndSingleUse(bool totp, bool correctPassword, bool correctCode,
        string? invalidation = null)
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        if (totp) await fixture.EnableTotpAsync();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [LoginSessionService.AccountSsoKey] = "true", [AccountAdmission.UnifiedConfigurationKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        }).Build();
        var sid = Guid.NewGuid().ToString("N");
        var peer = Guid.NewGuid().ToString("N");
        var subject = fixture.UserId;
        const string client = "fixture-account-web";
        var hosted = new HostedSecurityHandoff(new EphemeralDataProtectionProvider(), Options.Create(new ProfileOptions
        {
            HostedSecurityClientId = client, HostedSecurityReturnUri = "https://fixture.example.test/me/security",
        }));
        var token = new ClaimsPrincipal(new ClaimsIdentity(
            [new(OpenIddictConstants.Claims.Subject, subject), new(PandaAuthClaims.SsoSessionId, sid)], "fixture-bearer"));
        token.SetPresenters(client);
        var ticket = hosted.Issue(token, new string('a', 43))!.Ticket;
        var cookies = new BrowserSessions(BrowserSubject(subject, sid), null);
        await using var provider = new ServiceCollection().AddSingleton<IAuthenticationService>(cookies).BuildServiceProvider();
        using var setup = fixture.Host.Services.CreateScope();
        var directory = setup.ServiceProvider.GetRequiredService<SessionRevocationService>();
        var user = (await setup.ServiceProvider.GetRequiredService<UserService>().FindByIdAsync(subject))!;
        AccountBrowserSession Entry(string id) => new()
        {
            UserId = subject, SecurityVersion = AccountSecurityVersion.From(user),
            SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, id),
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
        };
        await directory.RecordAsync(Entry(sid), default);
        await directory.RecordAsync(Entry(peer), default);
        string[] expected = [SessionRevocationService.Describe(Entry(peer), sid).Selector];

        async Task<IActionResult> Submit(MfaController.DeviceConfirmation body)
        {
            using var scope = fixture.Host.Services.CreateScope();
            var services = scope.ServiceProvider;
            var context = new DefaultHttpContext { RequestServices = provider };
            context.Request.Path = PandaAuthProfileApi.HostedSecurityMfa + "/devices/revoke-others";
            context.Request.Headers[PandaAuthProfileApi.HostedSecurityTicketHeader] = ticket;
            IActionResult? result = null;
            await hosted.BindBrowserAsync(context, async request =>
            {
                var controller = ActivatorUtilities.CreateInstance<MfaController>(services);
                controller.ControllerContext = new ControllerContext { HttpContext = request };
                result = await controller.ConfirmOtherDevices(body, services.GetRequiredService<MfaChallengeStore>(),
                    services.GetRequiredService<SessionRevocationService>(), config, TimeProvider.System, default);
            });
            return result!;
        }

        var started = Assert.IsType<OkObjectResult>(await Submit(new() { ExpectedOthers = expected }));
        var data = System.Text.Json.JsonSerializer.SerializeToElement(started.Value);
        Assert.Equal(totp, data.GetProperty("totpRequired").GetBoolean());
        var confirm = new MfaController.DeviceConfirmation
        {
            ExpectedOthers = expected, ChallengeId = data.GetProperty("challengeId").GetGuid(),
            CurrentPassword = correctPassword ? fixture.AdminPassword : "wrong",
            TotpCode = totp && correctCode ? fixture.CurrentTotpCode() : null,
        };
        if (invalidation == "expired")
        {
            var db = setup.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var past = DateTimeOffset.UtcNow.AddMinutes(-1);
            Assert.Equal(1, await db.MfaChallenges.Where(c => c.Id == confirm.ChallengeId)
                .ExecuteUpdateAsync(update => update.SetProperty(c => c.ExpiresAt, past)));
        }
        var late = Guid.NewGuid().ToString("N");
        if (invalidation == "changed") await directory.RecordAsync(Entry(late), default);
        var valid = correctPassword && (!totp || correctCode) && invalidation is null;
        var result = await Submit(confirm);
        if (invalidation is not null) Assert.IsType<ConflictResult>(result);
        else if (valid) Assert.IsType<NoContentResult>(result);
        else Assert.IsType<ForbidResult>(result);
        if (invalidation == "changed")
        {
            Assert.False(await directory.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, late, default));
            await directory.RevokeAsync(PandaAuthSessionApi.SsoPartition, late, default);
        }
        Assert.IsType<ConflictResult>(await Submit(confirm));
        Assert.Equal(valid, await directory.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, peer, default));
        Assert.False(await directory.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, sid, default));
    }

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
            var cookies = new BrowserSessions(BrowserSubject("different-subject", sid), publicSession);
            await using var provider = new ServiceCollection().AddSingleton<IAuthenticationService>(cookies).BuildServiceProvider();
            var context = new DefaultHttpContext { RequestServices = provider };
            context.Request.Path = PandaAuthProfileApi.HostedSecurityMfa + "/totp/confirm";
            var login = new LoginSessionService(null!, TimeProvider.System);
            if (browserTicket is not null) context.Request.Headers[PandaAuthProfileApi.HostedSecurityTicketHeader] = browserTicket;
            var reached = false;
            await service.BindBrowserAsync(context, async request =>
            {
                reached = true;
                Assert.Equal(subject, request.User.FindFirstValue(ClaimTypes.NameIdentifier));
                var binding = HostedSecurityHandoff.Current(request);
                Assert.Equal(LoginSessionService.PublicScheme, binding.Scheme);
                Assert.Equal(destination + "#state=" + state, binding.Location);
                await login.MarkMfaAsync(request, MfaClaimTypes.Totp);
                Assert.Equal(LoginSessionService.PublicScheme, cookies.UpdatedScheme);
                Assert.Equal(subject, cookies.Updated?.FindFirstValue(ClaimTypes.NameIdentifier));
                Assert.Equal(sid, cookies.Updated?.FindFirstValue(PandaAuthClaims.SsoSessionId));
                Assert.Equal(MfaClaimTypes.Totp, cookies.Updated?.FindFirstValue(MfaClaimTypes.Method));
                request.User = BrowserSubject(subject, Guid.NewGuid().ToString("N"));
                await Assert.ThrowsAsync<InvalidOperationException>(() => login.MarkMfaAsync(request, MfaClaimTypes.Totp));
            });
            Assert.Equal(accepted, reached);
            Assert.Equal(accepted ? 1 : 0, cookies.SignIns);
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
        public string? UpdatedScheme { get; private set; }
        public ClaimsPrincipal? Updated { get; private set; }
        public int SignIns { get; private set; }
        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties)
        {
            SignIns++;
            UpdatedScheme = scheme;
            Updated = principal;
            return Task.CompletedTask;
        }
        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
    }
}
