using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Infrastructure;
using PandaAuth.Server.Infrastructure.Persistence;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using OpenIddict.Abstractions;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Domain;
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

    private static async Task<SecurityProtocolFixture> Fixture(RegistrationMail mail, string mode = "Isolated",
        MarkerClock? markerClock = null, bool publicSso = false, IReadOnlySet<string>? approved = null)
    {
        var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            if (approved is not null) services.AddSingleton(new PublicRegistrationRecipients(approved));
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
            if (markerClock is not null)
            {
                var roster = new NewEnvironmentRecipients(new HashSet<string> { Email, Member });
                services.AddSingleton(roster);
                services.AddScoped<NewEnvironmentNotices>();
                services.AddScoped(sp => new NewEnvironmentLogin(sp.GetRequiredService<PandaAuthDbContext>(),
                    sp.GetRequiredService<NewEnvironmentNotices>(), roster, sp.GetRequiredService<IDataProtectionProvider>(), markerClock));
            }
        }, new Dictionary<string, string>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/", ["Auth:HttpsRequired"] = "true",
            ["Auth:AccountEntry:Mode"] = mode,
            ["Auth:AccountEntry:ClientId"] = Client, ["Auth:AccountEntry:RedirectUri"] = Callback,
            ["Auth:AccountEntry:DisplayName"] = "Bamboo",
            ["Auth:EmailLogin:BambooWebEnabled"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            [LoginSessionService.AccountSsoKey] = (!publicSso).ToString(),
            [PublicSso.Key] = publicSso ? "Bamboo" : "Off",
            ["Auth:EmailLogin:AccountWebEnabled"] = publicSso.ToString(),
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

    private sealed class MarkerClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static string[] Markers(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var cookies)
            ? cookies.Where(c => c.StartsWith(NewEnvironmentLogin.Prefix, StringComparison.Ordinal)).ToArray() : [];

    [PostgresFact]
    public async Task RegistrationSetsOnlyABaselineAndInteractiveLoginsUseFixedPerAccountExpiry()
    {
        var mail = new RegistrationMail();
        var clock = new MarkerClock();
        await using var fixture = await Fixture(mail, markerClock: clock);
        await using var db = fixture.Context();
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        using var sent = await Submit(browser, "/register", await Page(browser, "/register"), ("Email", Email));
        using var complete = await Submit(browser, "/register", await sent.Content.ReadAsStringAsync(),
            ("Proof", mail.Proof!), ("Password", Password));
        var marker = Assert.Single(Markers(complete));
        Assert.Contains("max-age=2592000", marker, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", marker, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", marker, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", marker, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", marker, StringComparison.OrdinalIgnoreCase);
        var subject = await db.Users.Where(u => u.Email == Email).Select(u => u.Id).SingleAsync();
        Assert.DoesNotContain(subject, marker);
        Assert.DoesNotContain(Email, marker);
        using var finish = await browser.GetAsync(complete.Headers.Location);
        Assert.Equal(Callback, finish.Headers.Location?.GetLeftPart(UriPartial.Path));
        Assert.Empty(await db.NewEnvironmentNotices.ToListAsync());

        async Task Login(HttpClient client, string email, string password, bool creates)
        {
            using var entry = await client.GetAsync(Request(false));
            Assert.Equal("/login", entry.Headers.Location?.OriginalString);
            using var login = await SignIn(client, await Page(client, "/login"), email, password);
            Assert.Equal(creates ? 1 : 0, Markers(login).Length);
            using var authorized = await client.GetAsync(login.Headers.Location);
            Assert.Equal(Callback, authorized.Headers.Location?.GetLeftPart(UriPartial.Path));
        }

        // A platform account is outside the public pilot even on a public entry.
        await Login(browser, Member, fixture.AdminPassword, false);
        await db.Users.Where(u => u.Id == fixture.UserId).ExecuteUpdateAsync(s =>
            s.SetProperty(u => u.Audience, AccountAudience.Public));
        await Login(browser, Member, fixture.AdminPassword, true);
        clock.Now = clock.Now.AddDays(29);
        await Login(browser, Email, Password, false);
        await Login(browser, Member, fixture.AdminPassword, false);
        Assert.Single(await db.NewEnvironmentNotices.ToListAsync());
        using var other = Browser(fixture);
        await Login(other, Email, Password, true);
        clock.Now = clock.Now.AddDays(1);
        await Login(browser, Email, Password, true);
        await Login(other, Email, Password, false);
        var notices = await db.NewEnvironmentNotices.Include(n => n.Event).ToListAsync();
        Assert.Equal(3, notices.Select(n => n.EventId).Distinct().Count());
        Assert.Equal(2, notices.Count(n => n.Event.UserId == subject));
        Assert.All(notices, n =>
        {
            Assert.Equal("login.new_environment", n.Event.EventType);
            Assert.Null(n.Event.IpAddress);
            Assert.Null(n.Event.UserAgent);
            Assert.Null(n.Event.Metadata);
            Assert.NotNull(n.AvailableAt);
            Assert.Null(n.Accepted);
        });
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SharedLoginStagesOnlyAfterMfaAndSilentSsoNeverStages(bool publicSso)
    {
        await using var fixture = await Fixture(new RegistrationMail(), "Shared", new MarkerClock(), publicSso);
        await using var db = fixture.Context();
        await fixture.EnableTotpAsync(administrator: false);
        await db.Users.Where(u => u.Id == fixture.UserId).ExecuteUpdateAsync(s =>
            s.SetProperty(u => u.Audience, AccountAudience.Public));
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(false));
        using var wrong = await SignIn(browser, await Page(browser, "/login"), Member, "wrong");
        Assert.Empty(Markers(wrong));
        using var challenge = await SignIn(browser, await wrong.Content.ReadAsStringAsync(), Member, fixture.AdminPassword);
        Assert.Equal("/verify", challenge.Headers.Location?.OriginalString);
        Assert.Empty(Markers(challenge));
        using var invalid = await Submit(browser, "/verify", await Page(browser, "/verify"), ("Code", "invalid"));
        Assert.Empty(Markers(invalid));
        Assert.Empty(await db.NewEnvironmentNotices.ToListAsync());
        var page = await invalid.Content.ReadAsStringAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 2)
            .Select(_ => Submit(browser, "/verify", page, ("Code", fixture.CurrentTotpCode()))));
        using var winner = Assert.Single(results, r => r.StatusCode == HttpStatusCode.Redirect);
        using var stale = Assert.Single(results, r => r.StatusCode == HttpStatusCode.Conflict);
        Assert.Single(Markers(winner));
        Assert.Empty(Markers(stale));
        using var finish = await browser.GetAsync(winner.Headers.Location);
        Assert.Equal(Callback, finish.Headers.Location?.GetLeftPart(UriPartial.Path));
        using var silent = await browser.GetAsync(Request(false, "reuse", "none"));
        Assert.True(QueryHelpers.ParseQuery(silent.Headers.Location!.Query).ContainsKey("code"));
        Assert.Empty(Markers(silent));
        Assert.Equal(fixture.UserId, (await db.NewEnvironmentNotices.Include(n => n.Event).SingleAsync()).Event.UserId);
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

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RecoveryRetainsNoCredentialsAndAlwaysRequiresFreshLogin(bool publicSso)
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, publicSso ? "Shared" : "Isolated", publicSso: publicSso);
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
    public async Task PublicScopeWithoutRegistrationApprovalsDoesNotSendOrReserveOnRetry()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, "Shared", publicSso: true);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        using var sent = await Submit(browser, "/register", await Page(browser, "/register"), ("Email", Email));
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        var verify = await sent.Content.ReadAsStringAsync();
        Assert.Null(mail.Address);
        using var retry = await Submit(browser, "/register", verify, ("EntryAction", "resend"));
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Null(mail.Address);
        await using var db = fixture.Context();
        Assert.False(await db.PublicRegistrationChallenges.AnyAsync());
    }

    [PostgresFact]
    public async Task PublicScopeRechecksOriginalAddressBeforeCompletionAndResend()
    {
        const string other = "other@example.test";
        var approved = new HashSet<string> { Email };
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, "Shared", publicSso: true, approved: approved);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        using var sent = await Submit(browser, "/register", await Page(browser, "/register"), ("Email", Email));
        var verify = await sent.Content.ReadAsStringAsync();
        Assert.Equal(Email, mail.Address);
        var proof = Assert.IsType<string>(mail.Proof);
        approved.Remove(Email);
        approved.Add(other);
        using var refused = await Submit(browser, "/register", verify,
            ("Email", other), ("Proof", proof), ("Password", Password));
        Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
        using var retry = await Submit(browser, "/register", await refused.Content.ReadAsStringAsync(),
            ("EntryAction", "resend"), ("Email", other));
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Equal(proof, mail.Proof);
        await using var db = fixture.Context();
        Assert.Null((await db.PublicRegistrationChallenges.SingleAsync()).ConsumedAt);
        Assert.False(await db.Users.AnyAsync(u => u.Email == Email || u.Email == other));
    }

    [PostgresFact]
    public async Task PublicScopeUsesTheSameApprovalAtTheIssuerAndTheShortEntry()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, "Shared", publicSso: true, approved: new HashSet<string> { Email });
        using var browser = Browser(fixture, "auth");
        using var start = await browser.GetAsync(Request(true));
        using var entry = await browser.GetAsync(start.Headers.Location);
        var html = await entry.Content.ReadAsStringAsync();
        Task<HttpResponseMessage> Send(string address) => browser.PostAsync("/account/public/register/send", Form(
            ("Intent", Field(html, "Intent")), ("Email", address),
            ("__RequestVerificationToken", Field(html, "__RequestVerificationToken"))));
        using var denied = await Send(Email.ToUpperInvariant());
        Assert.Equal(HttpStatusCode.OK, denied.StatusCode);
        Assert.True(Guid.TryParse(Field(await denied.Content.ReadAsStringAsync(), "Challenge"), out _));
        Assert.Null(mail.Address);
        await using var db = fixture.Context();
        Assert.False(await db.PublicRegistrationChallenges.AnyAsync());
        using var sent = await Send(Email);
        Assert.Equal(denied.StatusCode, sent.StatusCode);
        Assert.Equal(Email, mail.Address);
        Assert.Equal(Email, (await db.PublicRegistrationChallenges.SingleAsync()).Email);
    }

    [PostgresFact]
    public async Task PublicScopeBindsRegistrationAndRejectsContinuationAfterModeChange()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail, "Shared", publicSso: true, approved: new HashSet<string> { Email });
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        using var sent = await Submit(browser, "/register", await Page(browser, "/register"), ("Email", Email));
        using var complete = await Submit(browser, "/register", await sent.Content.ReadAsStringAsync(),
            ("Proof", mail.Proof!), ("Password", Password));
        var cookies = complete.Headers.GetValues("Set-Cookie");
        Assert.Contains(cookies, c => c.StartsWith(PublicSso.Scheme + "=", StringComparison.Ordinal));
        Assert.DoesNotContain(cookies, c => c.StartsWith(LoginSessionService.PublicScheme + "=", StringComparison.Ordinal));
        using var finish = await browser.GetAsync(complete.Headers.Location);
        Assert.Equal(Callback, finish.Headers.Location?.GetLeftPart(UriPartial.Path));
        using var other = Browser(fixture);
        using var login = await other.GetAsync(Request(false));
        Assert.Equal("/login", login.Headers.Location?.OriginalString);
        var config = fixture.Host.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>();
        config[PublicSso.Key] = "Off";
        config[LoginSessionService.AccountSsoKey] = "true";
        using var stale = await other.GetAsync("/account/entry/login");
        Assert.Equal(HttpStatusCode.Gone, stale.StatusCode);
        using var silent = await browser.GetAsync(Request(false, "changed", "none"));
        Assert.Equal("login_required", QueryHelpers.ParseQuery(silent.Headers.Location!.Query)["error"].ToString());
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

    [PostgresFact]
    public async Task OnlyASameOriginFormCanAdvanceTheEntryEvenWithAValidToken()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        var form = await Page(browser, "/register");
        foreach (var (origin, site) in new[]
        {
            ("https://bamboo.pandacloud.cc", "same-site"),
            ("https://account.pandacloud.cc", "cross-site"),
            ("null", "same-origin"),
            ("https://account.pandacloud.cc:8443", "same-origin")
        })
        {
            browser.DefaultRequestHeaders.Add("Origin", origin);
            browser.DefaultRequestHeaders.Add("Sec-Fetch-Site", site);
            using var rejected = await Submit(browser, "/register", form, ("Email", Email));
            Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
            Assert.Null(mail.Address);
            browser.DefaultRequestHeaders.Remove("Origin");
            browser.DefaultRequestHeaders.Remove("Sec-Fetch-Site");
        }
        browser.DefaultRequestHeaders.Add("Origin", "https://account.pandacloud.cc");
        browser.DefaultRequestHeaders.Add("Sec-Fetch-Site", "same-origin");
        using var accepted = await Submit(browser, "/register", form, ("Email", Email));
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        Assert.Equal(Email, mail.Address);
        browser.DefaultRequestHeaders.Remove("Origin");
        browser.DefaultRequestHeaders.Add("Origin", "null");
        browser.DefaultRequestHeaders.Add("Sec-Fetch-Mode", "navigate");
        browser.DefaultRequestHeaders.Add("Sec-Fetch-Dest", "document");
        using var switched = await Submit(browser, "/register", await accepted.Content.ReadAsStringAsync(), ("EntryAction", "login"));
        Assert.True(switched.Headers.Location?.OriginalString == "/login");
    }

    [PostgresFact]
    public async Task TwoColdTabsNeverSelectEachOthersDestinationOrAdvanceWithoutConfirmation()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var first = Browser(fixture);
        using var second = Browser(fixture);
        var starts = await Task.WhenAll(first.GetAsync(Request(true)), second.GetAsync(Request(false, "other")));
        using var registration = starts[0];
        using var login = starts[1];
        using var browser = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = first.BaseAddress!, AllowAutoRedirect = false, HandleCookies = false
        });
        var cookies = starts.SelectMany(r => r.Headers.GetValues("Set-Cookie"))
            .Where(c => c.StartsWith("__Host-PandaEntry-", StringComparison.Ordinal))
            .Select(c => c.Split(';')[0]).ToList();
        Assert.Equal(2, cookies.Select(c => c.Split('=')[0]).Distinct().Count());
        browser.DefaultRequestHeaders.Add("Cookie", string.Join("; ", cookies));
        foreach (var path in new[] { "/register", "/login" })
        {
            using var ambiguous = await browser.GetAsync("/account/entry" + path);
            Assert.True(ambiguous.Headers.Location?.OriginalString == "/entry-error");
        }
        using var conflict = await browser.GetAsync("/account/entry/entry-error");
        cookies.AddRange(conflict.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        browser.DefaultRequestHeaders.Remove("Cookie");
        browser.DefaultRequestHeaders.Add("Cookie", string.Join("; ", cookies));
        var html = await conflict.Content.ReadAsStringAsync();
        using var invalid = await Submit(browser, "/entry-error", html, ("EntryAction", "login"));
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        await using var db = fixture.Context();
        Assert.Equal(2, await db.AccountEntries.CountAsync());
        using var cancel = await Submit(browser, "/entry-error", html, ("EntryAction", "cancel"));
        Assert.True(cancel.Headers.Location?.OriginalString == "https://bamboo.pandacloud.cc/");
        Assert.False(await db.AccountEntries.AnyAsync());
        Assert.Null(mail.Address);
    }

    [PostgresFact]
    public async Task AnotherClientAndADifferentRegisteredCallbackCannotUseTheTransaction()
    {
        await using var fixture = await Fixture(new RegistrationMail());
        const string other = "other-public-entry";
        const string alternative = "https://bamboo.pandacloud.cc/callback/other";
        await fixture.RegisterClientAsync(other, callbackUri: new Uri(Callback), publicClient: true);
        using var scope = fixture.Host.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = (await apps.FindByClientIdAsync(Client))!;
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        descriptor.RedirectUris.Add(new Uri(alternative));
        await apps.UpdateAsync(app, descriptor);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(false));
        var form = await Page(browser, "/login");
        using var complete = await SignIn(browser, form, Member, fixture.AdminPassword);
        var exact = complete.Headers.Location!.OriginalString;
        using var wrongClient = await browser.GetAsync(exact.Replace("client_id=" + Client, "client_id=" + other));
        using var wrongCallback = await browser.GetAsync(exact.Replace(Uri.EscapeDataString(Callback), Uri.EscapeDataString(alternative)));
        foreach (var response in new[] { wrongClient, wrongCallback })
        {
            Assert.False(response.Headers.Location?.OriginalString.Contains("code=", StringComparison.Ordinal) == true);
            Assert.False(response.Headers.Location?.OriginalString is "/login" or "/register");
        }
        using var original = await browser.GetAsync(exact);
        Assert.True(original.Headers.Location?.GetLeftPart(UriPartial.Path) == Callback);
        Assert.True(QueryHelpers.ParseQuery(original.Headers.Location!.Query).ContainsKey("code"));
    }

    [PostgresFact]
    public async Task MigrationPreservesExistingUsersAndPruningIsBoundedAcrossStoreInstances()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync(targetMigration: "20261226035105_PrivateAccountTimeZone");
        await using var db = fixture.Context();
        const string entries = "20261227110131_AccountEntryTransactions";
        const string notices = "20261229053448_NewEnvironmentNoticeRecovery";
        Assert.Equal(new[] { entries, notices }, await db.Database.GetPendingMigrationsAsync());
        var user = await db.Users.AsNoTracking().SingleAsync(u => u.Id == fixture.UserId);
        await db.GetService<IMigrator>().MigrateAsync(entries);
        Assert.Equal(notices, Assert.Single(await db.Database.GetPendingMigrationsAsync()));
        Assert.Equal(user.SecurityStamp, (await db.Users.AsNoTracking().SingleAsync(u => u.Id == user.Id)).SecurityStamp);
        var now = DateTimeOffset.UtcNow;
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO panda_account_entries ("IdHash", "Payload", "Version", "ExpiresAt", "Busy")
            SELECT md5(n::text), 'expired', gen_random_uuid(), now() - interval '1 minute', false
            FROM generate_series(1, 5070) n
            """);
        string handle;
        using (var before = fixture.Host.Services.CreateScope())
            handle = await before.ServiceProvider.GetRequiredService<AccountEntryStore>().StartAsync("retained", default);
        await db.Database.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        Assert.False(await db.NewEnvironmentNotices.AnyAsync());
        Assert.Equal(user.SecurityStamp, (await db.Users.AsNoTracking().SingleAsync(u => u.Id == user.Id)).SecurityStamp);
        using var after = fixture.Host.Services.CreateScope();
        var store = after.ServiceProvider.GetRequiredService<AccountEntryStore>();
        var retained = await store.ReadAsync(AccountEntryStore.Hash(handle), default);
        Assert.NotNull(retained);
        Assert.Equal("retained", store.Open<string>(retained));
        Assert.DoesNotContain("retained", retained.Payload);
        Assert.DoesNotContain(handle, retained.Payload);
        Assert.Equal(5000, await AccountEntryStore.PruneAsync(db, now, 5000, default));
        Assert.Equal(38, await AccountEntryStore.PruneAsync(db, now, 5000, default));
        Assert.Equal(1, await db.AccountEntries.CountAsync());
        retained.Version = Guid.NewGuid();
        Assert.Null(store.Open<string>(retained));
        Assert.False(await store.ConsumeAsync(retained, default));
    }

    [PostgresFact]
    public async Task LostProgressAfterEmailNeverReplaysTheSideEffectOrReturnsTheUncommittedForm()
    {
        var mail = new RegistrationMail();
        await using var fixture = await Fixture(mail);
        using var browser = Browser(fixture);
        using var start = await browser.GetAsync(Request(true));
        var page = await Page(browser, "/register");
        await using var db = fixture.Context();
        await db.Database.ExecuteSqlRawAsync("""
            CREATE FUNCTION fixture_pause_entry() RETURNS trigger LANGUAGE plpgsql AS
            'BEGIN RAISE EXCEPTION ''fixture paused''; END';
            CREATE TRIGGER pause_entry BEFORE UPDATE ON panda_account_entries
            FOR EACH ROW WHEN (OLD."Busy" AND NOT NEW."Busy") EXECUTE FUNCTION fixture_pause_entry()
            """);
        using var paused = await Submit(browser, "/register", page, ("Email", Email));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, paused.StatusCode);
        Assert.DoesNotContain("name=\"Proof\"", await paused.Content.ReadAsStringAsync());
        Assert.Equal(Email, mail.Address);
        var proof = mail.Proof;
        await db.Database.ExecuteSqlRawAsync("DROP TRIGGER pause_entry ON panda_account_entries");
        using var retry = await Submit(browser, "/register", page, ("Email", Email));
        Assert.Equal(HttpStatusCode.Conflict, retry.StatusCode);
        Assert.True(proof == mail.Proof);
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
