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

    private static async Task<string> Page(HttpClient browser, string path)
    {
        using var response = await browser.GetAsync("/account/entry" + path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        return await response.Content.ReadAsStringAsync();
    }
}
