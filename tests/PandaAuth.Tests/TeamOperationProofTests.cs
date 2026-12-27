using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TeamOperationProofTests
{
    [PostgresFact]
    public async Task Public_team_handoff_requires_the_current_password_and_live_authenticator()
    {
        const string issuer = "https://auth.pandacloud.cc/";
        const string client = "fixture-team-account";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer.TrimEnd('/'),
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            ["Auth:HttpsRequired"] = "true",
            ["Profile:HostedSecurityClientId"] = client,
            ["Profile:HostedSecurityReturnUri"] = "https://account.pandacloud.cc/me/security",
            [HostedOperationProof.EnabledKey] = "true",
        });
        await fixture.EnableTotpAsync(administrator: false);
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<PandaAuthDbContext>();
        var user = await db.Users.SingleAsync(u => u.Id == fixture.UserId);
        user.Audience = AccountAudience.Public;
        user.EmailConfirmed = true;
        user.EmailActivationPending = false;
        await db.SaveChangesAsync();
        var signIn = new DefaultHttpContext { RequestServices = services };
        signIn.Request.Scheme = "https";
        signIn.Request.Host = new HostString("auth.pandacloud.cc");
        await services.GetRequiredService<LoginSessionService>().SignInAsync(signIn, user, false, emailLogin: true);
        var cookie = signIn.Response.Headers.SetCookie.Single()!.Split(';')[0];
        var options = services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(LoginSessionService.PublicScheme);
        var principal = options.TicketDataFormat.Unprotect(cookie.Split('=', 2)[1])!.Principal;
        var sid = principal.FindFirstValue(PandaAuthClaims.SsoSessionId)!;
        Assert.Single(await db.AccountBrowserSessions.Where(s => s.UserId == user.Id).ToListAsync());
        var bearer = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("sub", user.Id), new Claim(PandaAuthClaims.SsoSessionId, sid)], "fixture"));
        bearer.SetPresenters(client);
        var intent = new HostedOperationContext(new string('a', 43), new string('b', 64));
        var ticket = services.GetRequiredService<HostedSecurityHandoff>().Issue(bearer, intent.State)!;
        using var http = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions {
            BaseAddress = new Uri(issuer), AllowAutoRedirect = false, HandleCookies = false });
        http.DefaultRequestHeaders.Add(PandaAuthProfileApi.HostedSecurityTicketHeader, ticket.Ticket);
        http.DefaultRequestHeaders.Add("Cookie", cookie);
        using var csrf = await http.GetAsync(PandaAuthProfileApi.HostedSecurityMfa + "/antiforgery");
        Assert.Equal(HttpStatusCode.OK, csrf.StatusCode);
        var requestToken = (await csrf.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
        http.DefaultRequestHeaders.Remove("Cookie");
        http.DefaultRequestHeaders.Add("Cookie", cookie + "; " + csrf.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("RequestVerificationToken", requestToken);
        Task<HttpResponseMessage> Submit(string password, string code, HostedOperationContext operation) =>
            http.PostAsJsonAsync(HostedOperationProofApi.Issue, new { operation, currentPassword = password, totpCode = code });
        var password = fixture.AdminPassword;
        using var wrongState = await Submit(password, fixture.CurrentTotpCode(), intent with { State = new string('c', 43) });
        Assert.Equal(HttpStatusCode.BadRequest, wrongState.StatusCode);
        using var wrongPassword = await Submit(password + "!", fixture.CurrentTotpCode(), intent);
        Assert.Equal(HttpStatusCode.Forbidden, wrongPassword.StatusCode);
        var now = DateTimeOffset.UtcNow;
        var adjacentCodes = Enumerable.Range(-3, 7).Select(step => fixture.CurrentTotpCode(now.AddSeconds(step * 30))).ToHashSet();
        var invalidCode = Enumerable.Range(0, 8).Select(value => value.ToString("D6")).First(code => !adjacentCodes.Contains(code));
        using var wrongCode = await Submit(password, invalidCode, intent);
        Assert.Equal(HttpStatusCode.Forbidden, wrongCode.StatusCode);
        using var accepted = await Submit(password, fixture.CurrentTotpCode(), intent);
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        var grant = await accepted.Content.ReadFromJsonAsync<HostedOperationGrant>();
        Assert.NotNull(grant);
        var proof = services.GetRequiredService<HostedOperationProof>();
        var consume = new HostedOperationRedemption(intent, grant.ProofId);
        Assert.NotNull(await proof.RedeemAsync(user, sid, consume, default));
        Assert.Null(await proof.RedeemAsync(user, sid, consume, default));
    }
}
