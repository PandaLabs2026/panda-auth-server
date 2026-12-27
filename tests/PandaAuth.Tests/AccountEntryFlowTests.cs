using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Infrastructure.Persistence;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using OpenIddict.Abstractions;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed class AccountEntryFlowTests
{
    private const string Client = "bamboo-web";
    private const string Callback = "https://bamboo.pandacloud.cc/callback/pandaauth";
    private const string Verifier = "isolated-entry-protocol-client-code-verifier-0123456789";
    private const string Email = "writer@entry.example.test";
    private const string Password = "Synthetic!Password7890";

    private static async Task<SecurityProtocolFixture> Fixture(RegistrationMail mail, string mode = "Isolated")
    {
        var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/", ["Auth:HttpsRequired"] = "true",
            ["Auth:AccountEntry:Mode"] = mode,
            ["Auth:AccountEntry:ClientId"] = Client, ["Auth:AccountEntry:RedirectUri"] = Callback,
            ["Auth:AccountEntry:DisplayName"] = "Bamboo",
            ["Auth:EmailLogin:BambooWebEnabled"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            [PublicRegistrationController.EnabledConfiguration] = "true",
            ["Auth:PublicRegistration:ClientAllowlist"] = Client
        });
        await fixture.RegisterClientAsync(Client, callbackUri: new Uri(Callback), publicClient: true);
        using var scope = fixture.Host.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = (await apps.FindByClientIdAsync(Client))!;
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        descriptor.Properties[AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(true);
        await apps.UpdateAsync(app, descriptor);
        return fixture;
    }

    private static HttpClient Browser(SecurityProtocolFixture fixture, string host = "account") =>
        fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri($"https://{host}.pandacloud.cc/"),
            AllowAutoRedirect = false, HandleCookies = true
        });

    private static string Request(bool register, string state = "entry-state", string? prompt = null) =>
        QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = Client, ["redirect_uri"] = Callback, ["response_type"] = "code",
            ["scope"] = "openid email", ["state"] = state, ["nonce"] = "entry-nonce", ["prompt"] = prompt,
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))),
            [PandaAuthPublicRegistration.IntentParameter] = register ? PandaAuthPublicRegistration.IntentValue : null
        });

    [PostgresFact]
    public async Task VisibleStepsUseOnlyCleanPathsAndKeepTheOriginalIssuer()
    {
        await using var fixture = await Fixture(new RegistrationMail());
        foreach (var register in new[] { true, false })
        {
            using var client = Browser(fixture);
            using var start = await client.GetAsync(Request(register));
            Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
            var path = register ? "/register" : "/login";
            Assert.True(start.Headers.Location?.OriginalString == path, "Expected clean Account path.");
            var cookie = Assert.Single(start.Headers.GetValues("Set-Cookie"), x => x.StartsWith("__Host-PandaEntry-", StringComparison.Ordinal));
            Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("domain=", cookie, StringComparison.OrdinalIgnoreCase);
            var html = await Page(client, path);
            Assert.Contains("Bamboo", html);
            Assert.Contains("action=\"" + path + "\"", html);
            Assert.DoesNotContain("entry-state", html);
            Assert.DoesNotContain("continuation=", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("intent=", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("auth.pandacloud.cc", html);
            Assert.False(string.IsNullOrEmpty(Field(html, "EntryStamp")));
            using var old = Browser(fixture, "auth");
            using var original = await old.GetAsync(Request(register));
            Assert.StartsWith("/account/", original.Headers.Location!.OriginalString);
        }
    }

    private static Task<HttpResponseMessage> Submit(HttpClient browser, string path, string html,
        params (string Name, string Value)[] fields) =>
        browser.PostAsync("/account/entry" + path, Form([
            ("__RequestVerificationToken", Field(html, "__RequestVerificationToken")),
            ("EntryStamp", Field(html, "EntryStamp")), ..fields]));

    [PostgresFact]
    public async Task RegistrationIsOneTimeBoundToTheOriginalClientAndHasNoAmbientSession()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        Assert.True(start.Headers.Location?.OriginalString == "/register");
        var page = await Page(browser, "/register");
        Assert.Equal(Field(page, "EntryStamp"), Field(await Page(browser, "/register"), "EntryStamp"));
        using var send = await Submit(browser, "/register", page, ("Email", Email));
        Assert.Equal(HttpStatusCode.OK, send.StatusCode);
        Assert.Equal(Email, mail.Address);
        var proof = mail.Proof!;
        using var stale = await Submit(browser, "/register", page, ("Email", "wrong@example.test"));
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Equal(Email, mail.Address);

        var verify = await send.Content.ReadAsStringAsync();
        Assert.DoesNotContain(proof, verify);
        Assert.NotEqual(Field(page, "EntryStamp"), Field(verify, "EntryStamp"));
        using var wrong = await Submit(browser, "/register", verify, ("Proof", "wrong"), ("Password", Password));
        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        var retry = await wrong.Content.ReadAsStringAsync();
        Assert.DoesNotContain(Password, retry);
        using var finish = await Submit(browser, "/register", retry, ("Proof", proof), ("Password", Password));
        Assert.Equal(HttpStatusCode.Redirect, finish.StatusCode);
        Assert.False(finish.Headers.Contains("Set-Cookie"));
        var target = finish.Headers.Location!.OriginalString;
        Assert.StartsWith("/connect/authorize?", target);
        Assert.DoesNotContain(PandaAuthPublicRegistration.IntentParameter + "=", target);
        using var changed = await browser.GetAsync(Request(false, "different"));
        Assert.True(changed.Headers.Location?.OriginalString == "/entry-error");
        using var complete = await browser.GetAsync(target);
        Assert.True(complete.Headers.Location?.GetLeftPart(UriPartial.Path) == Callback);
        var callback = QueryHelpers.ParseQuery(complete.Headers.Location!.Query);
        Assert.Equal("entry-state", callback["state"].ToString());
        using var tokens = await browser.PostAsync("/connect/token", Form(
            ("client_id", Client), ("client_secret", SecurityProtocolFixture.Secret),
            ("grant_type", "authorization_code"), ("code", callback["code"].ToString()),
            ("redirect_uri", Callback), ("code_verifier", Verifier)));
        tokens.EnsureSuccessStatusCode();
        var payload = await tokens.Content.ReadFromJsonAsync<JsonElement>();
        var identity = JsonSerializer.Deserialize<JsonElement>(
            WebEncoders.Base64UrlDecode(payload.GetProperty("id_token").GetString()!.Split('.')[1]));
        Assert.Equal(Email, identity.GetProperty("email").GetString());
        Assert.False(identity.TryGetProperty(PandaAuthPublicRegistration.ResultClaim, out _));
        using var replay = await browser.GetAsync(target);
        Assert.True(replay.Headers.Location?.OriginalString == "/login");
        using var silent = await browser.GetAsync(Request(false, prompt: "none"));
        Assert.Equal("login_required", QueryHelpers.ParseQuery(silent.Headers.Location!.Query)["error"].ToString());
    }

    [PostgresFact]
    public async Task ConflictsRequireExplicitCancellationAndExpiredOrReplayedFormsAreInert()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        var original = await Page(browser, "/register");
        using var conflict = await browser.GetAsync(Request(false, "another"));
        Assert.True(conflict.Headers.Location?.OriginalString == "/entry-error");
        var error = await Page(browser, "/entry-error");
        using var close = await Submit(browser, "/entry-error", error, ("EntryAction", "cancel"));
        Assert.True(close.Headers.Location?.OriginalString == "https://bamboo.pandacloud.cc/");
        using var restart = await browser.GetAsync(Request(true, "new-request"));
        var next = await Page(browser, "/register");
        using var replay = await Submit(browser, "/register", original, ("Email", Email));
        Assert.Equal(HttpStatusCode.Conflict, replay.StatusCode);
        using var scope = fixture.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var row = await db.AccountEntries.SingleAsync();
        Assert.DoesNotContain("new-request", row.Payload);
        Assert.DoesNotContain(Client, row.Payload);
        await db.AccountEntries.ExecuteUpdateAsync(s => s.SetProperty(r => r.ExpiresAt, DateTimeOffset.UnixEpoch));
        using var expired = await Submit(browser, "/register", next, ("Email", Email));
        Assert.Equal(HttpStatusCode.Gone, expired.StatusCode);
        Assert.Null(mail.Address);
    }

    private const string Member = "security-admin@example.test";

    private static Task<HttpResponseMessage> SignIn(HttpClient browser, string html, string name, string password) =>
        Submit(browser, "/login", html, ("Entry.UserName", name), ("Entry.Password", password),
            ("Entry.ReturnUrl", "https://outside.invalid/"), ("Entry.Continuation", "untrusted"));

    [PostgresFact]
    public async Task SwitchToLoginUsesMfaAndConsumesExactlyOneMatchingAuthorization()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        await fixture.EnableTotpAsync();
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        var signUp = await Page(browser, "/register");
        using var switchToLogin = await Submit(browser, "/register", signUp, ("EntryAction", "login"));
        Assert.True(switchToLogin.Headers.Location?.OriginalString == "/login");
        using var obsolete = await Submit(browser, "/register", signUp, ("Email", Email));
        Assert.Equal(HttpStatusCode.Conflict, obsolete.StatusCode);
        Assert.Null(mail.Address);
        using var wrong = await SignIn(browser, await Page(browser, "/login"), Member, "wrong");
        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        var retry = await wrong.Content.ReadAsStringAsync();
        Assert.DoesNotContain("outside.invalid", retry);
        using var accepted = await SignIn(browser, retry, Member, fixture.AdminPassword);
        Assert.True(accepted.Headers.Location?.OriginalString == "/verify");
        Assert.False(accepted.Headers.Contains("Set-Cookie"));
        var challenge = await Page(browser, "/verify");
        using var invalid = await Submit(browser, "/verify", challenge, ("Code", "invalid"));
        Assert.Equal(HttpStatusCode.OK, invalid.StatusCode);
        var verify = await invalid.Content.ReadAsStringAsync();
        var contenders = await Task.WhenAll(Enumerable.Range(0, 2)
            .Select(_ => Submit(browser, "/verify", verify, ("Code", fixture.CurrentTotpCode()))));
        using var winner = Assert.Single(contenders, r => r.StatusCode == HttpStatusCode.Redirect);
        using var stale = Assert.Single(contenders, r => r.StatusCode == HttpStatusCode.Conflict);
        Assert.False(winner.Headers.Contains("Set-Cookie"));
        var target = winner.Headers.Location!.OriginalString;
        Assert.StartsWith("/connect/authorize?", target);
        Assert.DoesNotContain("outside.invalid", target);
        var parallel = await Task.WhenAll(browser.GetAsync(target), browser.GetAsync(target));
        using var result = Assert.Single(parallel, r => r.Headers.Location?.IsAbsoluteUri == true);
        using var denied = Assert.Single(parallel, r => r.Headers.Location?.IsAbsoluteUri != true);
        Assert.True(result.Headers.Location!.GetLeftPart(UriPartial.Path) == Callback &&
            QueryHelpers.ParseQuery(result.Headers.Location.Query).ContainsKey("code"));
        Assert.True(denied.Headers.Location?.OriginalString is "/entry-error" or "/login");
    }

    [PostgresFact]
    public async Task RecoveryRetainsNoCredentialsAndAlwaysRequiresFreshLogin()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(false));
        using var forgot = await Submit(browser, "/login", await Page(browser, "/login"), ("EntryAction", "forgot"));
        Assert.True(forgot.Headers.Location?.OriginalString == "/forgot-password");
        var emailPage = await Page(browser, "/forgot-password");
        using var recovery = await Submit(browser, "/forgot-password", emailPage, ("Email", Member));
        Assert.True(recovery.Headers.Location?.OriginalString == "/recovery");
        Assert.Equal(Member, mail.Address);
        Assert.False(string.IsNullOrWhiteSpace(mail.Proof));
        var reset = await Page(browser, "/recovery");
        Assert.DoesNotContain(mail.Proof!, reset);
        Assert.DoesNotContain(Member, reset);
        using var wrong = await Submit(browser, "/recovery", reset, ("Token", "wrong"), ("NewPassword", Password));
        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        var retry = await wrong.Content.ReadAsStringAsync();
        Assert.DoesNotContain(Password, retry);
        using var done = await Submit(browser, "/recovery", retry, ("Token", mail.Proof!), ("NewPassword", Password));
        Assert.True(done.Headers.Location?.OriginalString == "/login");
        using var old = await SignIn(browser, await Page(browser, "/login"), Member, fixture.AdminPassword);
        Assert.Equal(HttpStatusCode.OK, old.StatusCode);
        using var login = await SignIn(browser, await old.Content.ReadAsStringAsync(), Member, Password);
        Assert.True(login.Headers.Location?.OriginalString.StartsWith("/connect/authorize?", StringComparison.Ordinal) == true);
        using var resumed = await browser.GetAsync(login.Headers.Location);
        Assert.True(resumed.Headers.Location?.GetLeftPart(UriPartial.Path) == Callback);
    }

    [PostgresFact]
    public async Task IsolatedEntryDoesNotReuseOrReplaceAnExistingSharedSignIn()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, "Shared");
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(false));
        using var signIn = await SignIn(browser, await Page(browser, "/login"), Member, fixture.AdminPassword);
        Assert.True(signIn.Headers.Location?.OriginalString.StartsWith("/connect/authorize?", StringComparison.Ordinal) == true);
        Assert.Contains(signIn.Headers.GetValues("Set-Cookie"), value => value.StartsWith(LoginSessionService.PublicScheme + "=", StringComparison.Ordinal));
        using var resume = await browser.GetAsync(signIn.Headers.Location);
        Assert.True(resume.Headers.Location?.GetLeftPart(UriPartial.Path) == Callback);
        var config = fixture.Host.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>();
        config["Auth:AccountEntry:Mode"] = "Isolated";
        using var isolated = await browser.GetAsync(Request(true, "isolated-state"));
        Assert.True(isolated.Headers.Location?.OriginalString == "/register");
        using var sent = await Submit(browser, "/register", await Page(browser, "/register"), ("Email", Email));
        using var complete = await Submit(browser, "/register", await sent.Content.ReadAsStringAsync(),
            ("Proof", mail.Proof!), ("Password", Password));
        Assert.False(complete.Headers.Contains("Set-Cookie"));
        using var finish = await browser.GetAsync(complete.Headers.Location);
        Assert.True(finish.Headers.Location?.GetLeftPart(UriPartial.Path) == Callback);
        using var silent = await browser.GetAsync(Request(false, "not-shared", "none"));
        Assert.Equal("login_required", QueryHelpers.ParseQuery(silent.Headers.Location!.Query)["error"].ToString());
        config["Auth:AccountEntry:Mode"] = "Shared";
        using var original = await browser.GetAsync(Request(false, "still-shared", "none"));
        var query = QueryHelpers.ParseQuery(original.Headers.Location!.Query);
        Assert.True(query.ContainsKey("code"));
        using var tokens = await browser.PostAsync("/connect/token", Form(
            ("client_id", Client), ("client_secret", SecurityProtocolFixture.Secret),
            ("grant_type", "authorization_code"), ("code", query["code"].ToString()),
            ("redirect_uri", Callback), ("code_verifier", Verifier)));
        tokens.EnsureSuccessStatusCode();
        var payload = await tokens.Content.ReadFromJsonAsync<JsonElement>();
        var identity = JsonSerializer.Deserialize<JsonElement>(
            WebEncoders.Base64UrlDecode(payload.GetProperty("id_token").GetString()!.Split('.')[1]));
        Assert.Equal(fixture.UserId, identity.GetProperty("sub").GetString());
    }

    [PostgresFact]
    public async Task MissingStoreOrChangedPolicyNeverFallsBackToAnIssuerForm()
    {
        await using var fixture = await Fixture(new RegistrationMail());
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(false));
        var login = await Page(browser, "/login");
        var config = fixture.Host.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>();
        config["Auth:AccountEntry:Mode"] = "Shared";
        using var changed = await SignIn(browser, login, Member, fixture.AdminPassword);
        Assert.Equal(HttpStatusCode.Gone, changed.StatusCode);
        config["Auth:AccountEntry:Mode"] = "Isolated";
        await using var db = fixture.Context();
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE panda_account_entries RENAME TO paused_entries");
        try
        {
            using var blocked = await browser.GetAsync("/account/entry/login");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, blocked.StatusCode);
            using var fresh = Browser(fixture);
            using var unavailable = await fresh.GetAsync(Request(true));
            Assert.True(unavailable.Headers.Location?.OriginalString == "/entry-error");
            using var error = await fresh.GetAsync("/account/entry/entry-error");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, error.StatusCode);
            Assert.DoesNotContain("entry-state", await error.Content.ReadAsStringAsync());
        }
        finally { await db.Database.ExecuteSqlRawAsync("ALTER TABLE paused_entries RENAME TO panda_account_entries"); }
        using var resume = await SignIn(browser, login, Member, fixture.AdminPassword);
        Assert.True(resume.Headers.Location?.OriginalString.StartsWith("/connect/authorize?", StringComparison.Ordinal) == true);
        await db.Users.Where(u => u.Id == fixture.UserId).ExecuteUpdateAsync(q => q.SetProperty(u => u.SecurityStamp, "changed"));
        using var revoked = await browser.GetAsync(resume.Headers.Location);
        Assert.True(revoked.Headers.Location?.OriginalString is "/login" or "/entry-error");
    }

    private static async Task<string> Page(HttpClient browser, string path)
    {
        using var response = await browser.GetAsync("/account/entry" + path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        return await response.Content.ReadAsStringAsync();
    }
}
