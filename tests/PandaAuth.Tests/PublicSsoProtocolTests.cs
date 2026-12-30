using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PublicSsoProtocolTests
{
    private const string Mode = "Auth:SessionState:PublicSso";
    private const string Account = PublicWebClientRegistrationCommand.AccountWebClient;
    private const string Bamboo = AccountEmailLogin.BambooWeb;
    private const string Sales = AccountEmailLogin.OasisSharedWeb;
    private const string Platform = "platform-test";
    private const string Email = "security-admin@example.test";
    private const string Scopes = "openid email offline_access";
    private static readonly Uri Issuer = new("https://auth.pandacloud.cc/");
    private static readonly Uri Logout = new("https://localhost/signed-out");

    internal static Dictionary<string, string> Settings(string mode) => new()
    {
        ["Auth:Issuer"] = Issuer.AbsoluteUri, ["Auth:HttpsRequired"] = "true",
        [AccountAdmission.UnifiedConfigurationKey] = "true", [Mode] = mode,
        [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        ["Auth:EmailLogin:AccountWebEnabled"] = "true",
        ["Auth:EmailLogin:BambooWebEnabled"] = "true",
        ["Auth:EmailLogin:OasisSharedWebEnabled"] = "true",
        ["Profile:CurrentVerifiedEmailClients"] = $"{Account},{Bamboo},{Sales}",
    };

    [Theory]
    [InlineData(Mode, "All")]
    [InlineData(Mode + ":Admin", "true")]
    [InlineData(LoginSessionService.AccountSsoKey, "true")]
    [InlineData("Auth:AccountEntry:Mode", "Isolated")]
    [InlineData("Auth:Issuer", "https://t0000.invalid/")]
    [InlineData("Auth:TenantRouting:Enabled", "true")]
    [InlineData("Auth:HttpsRequired", "false")]
    [InlineData(AccountAdmission.UnifiedConfigurationKey, "false")]
    [InlineData(PandaAuthSessionApi.SharedLogoutEnabled, "false")]
    [InlineData("Auth:EmailLogin:AccountWebEnabled", "false")]
    [InlineData("Auth:EmailLogin:BambooWebEnabled", "false")]
    [InlineData("Auth:EmailLogin:OasisSharedWebEnabled", "false")]
    public void NoImplicitScopeOrFallback(string key, string value)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(Settings("BambooAndSales")!).Build();
        PublicSso.Validate(config);
        config[key] = value;
        Assert.Throws<InvalidOperationException>(() => PublicSso.Validate(config));
    }

    [PostgresFact]
    public async Task EmailAndMfaShareOnlyTheChosenPublicClients_AndNeverThePlatformLogin()
    {
        await using var auth = await SecurityProtocolFixture.CreateAsync(settings: Settings("Bamboo"));
        foreach (var client in new[] { Account, Bamboo, Sales, Platform, "unrelated-public" })
            await auth.RegisterClientAsync(client, publicClient: client != Platform, logoutUri: Logout);
        await auth.EnableTotpAsync();
        using var browser = auth.Browser();
        browser.BaseAddress = Issuer;
        var platform = await auth.IssueAsync(browser, Platform);
        await RequiresLogin(browser, Account);
        var account = await auth.IssueAsync(browser, Account, Scopes, userName: Email);
        var bamboo = await auth.IssueAsync(browser, Bamboo, Scopes, silent: true);
        Assert.Equal(Sid(account), Sid(bamboo));
        Assert.NotEqual(Sid(platform), Sid(account));
        Assert.Equal(Sid(platform), Sid(await auth.IssueAsync(browser, Platform, silent: true)));
        await RequiresLogin(browser, Sales);
        await RequiresLogin(browser, "unrelated-public");
        // A separate public client establishes its own login and cannot replace the scoped one.
        var unrelated = await auth.IssueAsync(browser, "unrelated-public", Scopes);
        Assert.NotEqual(Sid(unrelated), Sid(account));
        Assert.Equal(Sid(bamboo), Sid(await auth.IssueAsync(browser, Account, Scopes, silent: true)));
        await Check(browser, bamboo, HttpStatusCode.OK);
        await LogoutAsync(browser, Bamboo, bamboo);
        await RequiresLogin(browser, Account);
        await Check(browser, account, HttpStatusCode.Unauthorized);
        await Check(browser, platform, HttpStatusCode.OK);
        await Check(browser, unrelated, HttpStatusCode.OK);
        using var other = auth.Browser();
        other.BaseAddress = Issuer;
        var fresh = await auth.IssueAsync(other, Bamboo, Scopes, userName: Email);
        await RequiresLogin(other, Platform);
        Assert.NotEqual(Sid(account), Sid(fresh));
        await Check(other, fresh, HttpStatusCode.OK);
    }

    [PostgresFact]
    public async Task DirectoryAndTargetedLogoutUseOnlyThePublicSessionsOfTheSameAccount()
    {
        await using var auth = await SecurityProtocolFixture.CreateAsync(settings: Settings("Bamboo"));
        await auth.RegisterClientAsync(Account, publicClient: true);
        await auth.RegisterClientAsync(Bamboo, publicClient: true);
        await auth.RegisterClientAsync(Platform);
        using var browser = auth.Browser();
        using var other = auth.Browser();
        browser.BaseAddress = other.BaseAddress = Issuer;
        var platform = await auth.IssueAsync(browser, Platform);
        var account = await auth.IssueAsync(browser, Account, Scopes, userName: Email);
        var bamboo = await auth.IssueAsync(other, Bamboo, Scopes, userName: Email);
        using var scope = auth.Host.Services.CreateScope();
        var services = scope.ServiceProvider;
        var config = services.GetRequiredService<IConfiguration>();
        var revocations = services.GetRequiredService<SessionRevocationService>();
        var api = new SessionStateController(revocations, config)
            { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() } };
        void As(string client) => api.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("client_id", client)], "verified"));
        As(PandaAuthSessionApi.AdminClientId);
        Assert.IsType<ForbidResult>(await api.RevokeSso(new(Sid(account)), default));
        As(PublicWebClientRegistrationCommand.AccountSessionClient);
        Assert.IsType<ForbidResult>(await api.RevokeSso(new(Sid(platform)), default));
        Assert.IsType<ForbidResult>(await api.ListSessions(new(auth.UserId, Sid(platform)), default));
        var result = Assert.IsType<OkObjectResult>(await api.ListSessions(new(auth.UserId, Sid(account)), default));
        var entries = Assert.IsType<BrowserSessionEntry[]>(result.Value);
        Assert.Equal(2, entries.Length);
        var selector = Assert.Single(entries, entry => !entry.Current).Selector;
        Assert.IsType<NoContentResult>(await api.RevokeOthers(new(auth.UserId, Sid(account), selector), default));
        await Check(other, bamboo, HttpStatusCode.Unauthorized);
        await RequiresLogin(other, Account);
        await Check(browser, platform, HttpStatusCode.OK);
        await Check(browser, account, HttpStatusCode.OK);
        Assert.IsType<NoContentResult>(await api.RevokeSso(new(Sid(account)), default));
        Assert.IsType<NoContentResult>(await api.RevokeSso(new(Sid(account)), default));
        await Check(browser, account, HttpStatusCode.Unauthorized);
        await Check(browser, platform, HttpStatusCode.OK);
    }

    [PostgresFact]
    public async Task SalesWithdrawalStopsExchangeAndBearer_RevokedLoginDoesNotReturnOnRestore()
    {
        await using var auth = await SecurityProtocolFixture.CreateAsync(settings: Settings("BambooAndSales"));
        foreach (var client in new[] { Account, Bamboo, Sales })
            await auth.RegisterClientAsync(client, publicClient: true, logoutUri: Logout);
        using var browser = auth.Browser();
        browser.BaseAddress = Issuer;
        var config = auth.Host.Services.GetRequiredService<IConfiguration>();
        var sales = await auth.IssueAsync(browser, Sales, Scopes, userName: Email);
        var bamboo = await auth.IssueAsync(browser, Bamboo, Scopes, silent: true);
        Assert.Equal(Sid(sales), Sid(bamboo));
        await Check(browser, sales, HttpStatusCode.OK);
        var blocked = await auth.IssueAsync(browser, Sales, Scopes, silent: true,
            beforeExchange: () => { config[Mode] = "Bamboo"; return Task.CompletedTask; },
            expected: HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", blocked.GetProperty("error").GetString());
        using var refresh = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = Sales, ["client_secret"] = SecurityProtocolFixture.Secret,
            ["grant_type"] = "refresh_token", ["refresh_token"] = sales.GetProperty("refresh_token").GetString()!,
        });
        using var refreshed = await browser.PostAsync("/connect/token", refresh);
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        await Check(browser, sales, HttpStatusCode.Unauthorized);
        await Check(browser, bamboo, HttpStatusCode.OK);
        await RequiresLogin(browser, Sales);
        var account = await auth.IssueAsync(browser, Account, Scopes, silent: true);
        await LogoutAsync(browser, Account, account);
        config[Mode] = "Off";
        await Check(browser, bamboo, HttpStatusCode.Unauthorized);
        config[Mode] = "BambooAndSales";
        await Check(browser, sales, HttpStatusCode.Unauthorized);
        await RequiresLogin(browser, Bamboo);
    }

    private static string Sid(JsonElement token) =>
        new JsonWebToken(token.GetProperty("id_token").GetString()).GetClaim(PandaAuthClaims.SsoSessionId).Value;

    private static async Task RequiresLogin(HttpClient browser, string client)
    {
        using var response = await browser.GetAsync($"/connect/authorize?client_id={client}" +
            "&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback&response_type=code&scope=openid" +
            "&state=opaque&nonce=nonce&code_challenge_method=S256&code_challenge=" + new string('a', 43) + "&prompt=none");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var query = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        Assert.False(query.ContainsKey("code"));
        Assert.Equal("login_required", query["error"].ToString());
    }

    private static async Task Check(HttpClient browser, JsonElement token, HttpStatusCode expected)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.GetProperty("access_token").GetString());
        using var result = await browser.SendAsync(request);
        Assert.Equal(expected, result.StatusCode);
    }

    private static async Task LogoutAsync(HttpClient browser, string client, JsonElement token)
    {
        using var fields = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = client, ["id_token_hint"] = token.GetProperty("id_token").GetString()!,
            ["post_logout_redirect_uri"] = Logout.AbsoluteUri,
        });
        using var response = await browser.PostAsync("/connect/logout", fields);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("1", Assert.Single(response.Headers.GetValues("X-Panda-Sso-Revoked")));
    }
}
