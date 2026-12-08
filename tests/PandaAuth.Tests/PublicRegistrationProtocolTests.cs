using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using Xunit.Abstractions;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationProtocolTests(ITestOutputHelper receipt)
{
    [PostgresFact]
    public async Task Disabled_public_registration_is_not_available()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        using var browser = fixture.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/register")).StatusCode);
    }

    [PostgresFact]
    public async Task Two_public_accounts_confirm_email_and_sign_in_independently()
    {
        var mailbox = new Mailbox();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:PublicRegistrationPilot"] = "true",
                ["Auth:PublicRegistrationPilotClientId"] = "knowledge-personal-pilot" });
        using var first = fixture.Browser();
        using var second = fixture.Browser();
        const string register = "/account/register";
        const string confirm = "/account/register/confirm";
        const string login = "/account/login";
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        const string alice = "alice@example.test";
        const string bob = "bob@example.test";

        Assert.Equal(HttpStatusCode.OK, (await Form(first, register, ("Email", alice))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Form(second, register, ("Email", bob))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await Form(second, confirm, ("Email", bob), ("Token", mailbox.Tokens[alice]), ("Password", password))).StatusCode);
        foreach (var (browser, email) in new[] { (first, alice), (second, bob) })
        {
            var result = await Form(browser, confirm, ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password));
            Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest,
                (await Form(browser, confirm, ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password))).StatusCode);
            Assert.Equal(HttpStatusCode.Redirect,
                (await Form(browser, login, ("UserName", email), ("Password", password), ("ReturnUrl", "/me/"))).StatusCode);
        }
        await using var db = fixture.Context();
        var accounts = db.Users.Where(u => u.Email == alice || u.Email == bob).ToArray();
        Assert.Equal(2, accounts.Length);
        Assert.All(accounts, u => Assert.True(u.EmailConfirmed));
        Assert.NotEqual(accounts[0].Id, accounts[1].Id);
    }

    [PostgresFact]
    public async Task Public_registration_cannot_attach_a_password_to_a_historical_email_account()
    {
        var mailbox = new Mailbox();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:PublicRegistrationPilot"] = "true",
                ["Auth:PublicRegistrationPilotClientId"] = "knowledge-personal-pilot" });
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var verification = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        const string email = "unconfirmed-historical@example.test";
        var historical = new PandaUser { UserName = email, Email = email, RegisterChannel = RegisterChannel.Email };
        Assert.True((await users.CreateAsync(historical)).Succeeded);
        using var browser = fixture.Browser();
        using var started = await Form(browser, "/account/register", ("Email", email));
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.False(mailbox.Tokens.ContainsKey(email));

        Assert.True((await verification.BeginEmailConfirmationAsync(historical.Id)).Succeeded);
        var token = mailbox.Tokens[email];
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var confirmation = await Form(browser, "/account/register/confirm",
            ("Email", email), ("Token", token), ("Password", password));
        Assert.Equal(HttpStatusCode.BadRequest, confirmation.StatusCode);
        Assert.True((await verification.ConsumeEmailConfirmationAsync(historical.Id, token)).Succeeded);
        await using var db = fixture.Context();
        var persisted = db.Users.Single(user => user.Id == historical.Id);
        Assert.True(persisted.EmailConfirmed);
        Assert.False(persisted.IsPublicSelfRegistered);
        Assert.Null(persisted.PasswordHash);
    }

    [PostgresFact]
    public async Task Closing_registration_and_reopening_preserve_existing_subjects_and_client_boundaries()
    {
        const string knowledgeClient = "knowledge-personal-pilot";
        const string issuer = "http://localhost/";
        var settings = new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer,
            ["Auth:PublicRegistrationPilot"] = "true",
            ["Auth:PublicRegistrationPilotClientId"] = knowledgeClient,
            ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        };
        var mailbox = new Mailbox();
        void ReplaceMail(IServiceCollection services) => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox);
        await using var fixture = await SecurityProtocolFixture.CreateAsync(ReplaceMail, settings);
        await fixture.RegisterClientAsync(knowledgeClient);
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await fixture.EnableTotpAsync();
        using (var scope = fixture.Host.Services.CreateScope())
        {
            await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
            await CloudControlRegistration.ApplyOnlyAsync(scope.ServiceProvider, new AuthOptions
            {
                Issuer = PandaMadeScopes.CloudIssuer, CloudControl = new() { Enabled = true },
            });
        }
        const string historicalEmail = "existing-email@example.test";
        const string pendingEmail = "pending-before-close@example.test";
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var registeredEmails = new[] { "existing-public-alice@example.test", "existing-public-bob@example.test" };
        var subjects = new Dictionary<string, string>();
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var existing = new PandaUser
            {
                UserName = historicalEmail, Email = historicalEmail, EmailConfirmed = true, RegisterChannel = RegisterChannel.Email,
            };
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(existing, password)).Succeeded);
            subjects.Add(historicalEmail, existing.Id);
        }

        using (var enrollment = fixture.Browser())
        {
            foreach (var email in registeredEmails.Append(pendingEmail))
            {
                using var begin = await Form(enrollment, "/account/register", ("Email", email));
                Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
                if (email == pendingEmail) continue;
                using var finish = await Form(enrollment, "/account/register/confirm",
                    ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password));
                Assert.Equal(HttpStatusCode.Redirect, finish.StatusCode);
            }
        }

        await using (var db = fixture.Context())
            foreach (var email in registeredEmails)
            {
                var user = db.Users.Single(user => user.Email == email);
                Assert.True(user.IsPublicSelfRegistered && user.EmailConfirmed);
                subjects.Add(email, user.Id);
            }
        await fixture.Host.DisposeAsync();

        settings["Auth:PublicRegistrationPilot"] = "false";
        await using (var closed = new SecurityProtocolFixture.Factory(fixture.ConnectionString, ReplaceMail, settings))
        {
            using var anonymous = Browser(closed);
            await VerifyRegistrationClosed(anonymous);
            foreach (var email in registeredEmails)
                await VerifyPublicAccess(closed, email);
            await VerifyHistoricalAccess(closed);
            using var admin = Browser(closed);
            var tokens = await fixture.IssueAsync(admin, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope);
            Assert.Equal(HttpStatusCode.OK, await SecurityProtocolFixture.ReadAdminAsync(admin, tokens.GetProperty("access_token").GetString()!));
        }
        receipt.WriteLine("PASS: closed restart blocked registration and confirmation, both public subjects, existing Email and TOTP admin retained access");

        settings.Remove("Auth:PublicRegistrationPilotClientId");
        await using (var missingClient = new SecurityProtocolFixture.Factory(fixture.ConnectionString, ReplaceMail, settings))
        {
            using var browser = Browser(missingClient);
            await Login(browser, registeredEmails[0]);
            await Denied(browser, Authorization(knowledgeClient, "openid", "http://localhost/callback"));
            await VerifyHistoricalAccess(missingClient);
        }
        receipt.WriteLine("PASS: reverting the client configuration denied public authorization without widening access or blocking historical Email login");

        settings["Auth:PublicRegistrationPilot"] = "true";
        settings["Auth:PublicRegistrationPilotClientId"] = knowledgeClient;
        await using (var reopened = new SecurityProtocolFixture.Factory(fixture.ConnectionString, ReplaceMail, settings))
        {
            using var enrollment = Browser(reopened);
            using var finish = await Form(enrollment, "/account/register/confirm",
                ("Email", pendingEmail), ("Token", mailbox.Tokens[pendingEmail]), ("Password", password));
            Assert.Equal(HttpStatusCode.Redirect, finish.StatusCode);
            foreach (var email in registeredEmails)
                await VerifyPublicAccess(reopened, email);
            await VerifyHistoricalAccess(reopened);
        }
        receipt.WriteLine("PASS: reopening the test host restored registration on the same data without changing existing subjects or management isolation");

        static HttpClient Browser(SecurityProtocolFixture.Factory host) => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(issuer), AllowAutoRedirect = false, HandleCookies = true,
        });

        async Task VerifyRegistrationClosed(HttpClient browser)
        {
            const string unavailableEmail = "unavailable-while-closed@example.test";
            foreach (var path in new[] { "/account/register", "/account/register/confirm" })
            {
                using var response = await browser.GetAsync(path);
                Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            }
            using var blocked = await Form(browser, "/account/register", "/account/login", ("Email", unavailableEmail));
            Assert.Equal(HttpStatusCode.NotFound, blocked.StatusCode);
            using var pending = await Form(browser, "/account/register/confirm", "/account/login",
                ("Email", pendingEmail), ("Token", mailbox.Tokens[pendingEmail]), ("Password", password));
            Assert.Equal(HttpStatusCode.NotFound, pending.StatusCode);
            Assert.False(mailbox.Tokens.ContainsKey(unavailableEmail));
            await using var db = fixture.Context();
            Assert.False(db.Users.Any(user => user.Email == unavailableEmail));
            Assert.False(db.Users.Single(user => user.Email == pendingEmail).EmailConfirmed);
        }

        async Task VerifyPublicAccess(SecurityProtocolFixture.Factory host, string email)
        {
            using var browser = Browser(host);
            await Login(browser, email);
            await VerifyTokens(browser, email, knowledgeClient, SecurityProtocolFixture.Secret, "openid", "http://localhost/callback");
            foreach (var authorization in new[]
            {
                CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.CloudConsoleWeb, [CloudControlScopes.ResourcesRead]),
                CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.CloudOperationWeb, [CloudControlScopes.SummaryRead]),
                CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.FleetAdminWeb, ["fleet.read"]),
                Authorization(PandaAuthAdminApi.ClientId, "openid " + PandaAuthAdminApi.Scope, "http://localhost/callback"),
            })
                await Denied(browser, authorization);
        }

        async Task VerifyHistoricalAccess(SecurityProtocolFixture.Factory host)
        {
            using var browser = Browser(host);
            await Login(browser, historicalEmail);
            await VerifyTokens(browser, historicalEmail, FirstPartyClients.MeWeb, "existing-fixture-secret",
                "openid profile", "https://fixture.invalid/" + FirstPartyClients.MeWeb + "/callback");
        }

        async Task Login(HttpClient browser, string email)
        {
            using var login = await Form(browser, "/account/login", ("UserName", email), ("Password", password), ("ReturnUrl", "/me/"));
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        }

        async Task VerifyTokens(HttpClient browser, string email, string client, string secret, string scopes, string callback)
        {
            using var authorized = await browser.GetAsync(Authorization(client, scopes, callback));
            Assert.Equal(HttpStatusCode.Redirect, authorized.StatusCode);
            var query = QueryHelpers.ParseQuery(authorized.Headers.Location!.Query);
            Assert.True(query.ContainsKey("code"), "Expected OIDC code for the existing user.");
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = client, ["client_secret"] = secret, ["grant_type"] = "authorization_code",
                ["code"] = query["code"].ToString(), ["redirect_uri"] = callback, ["code_verifier"] = RolloutVerifier,
            });
            using var exchange = await browser.PostAsync("/connect/token", form);
            Assert.Equal(HttpStatusCode.OK, exchange.StatusCode);
            using var tokens = JsonDocument.Parse(await exchange.Content.ReadAsStringAsync());
            var idToken = new JsonWebToken(tokens.RootElement.GetProperty("id_token").GetString()!);
            Assert.Equal(issuer, idToken.Issuer);
            Assert.Equal(subjects[email], idToken.Subject);
        }
    }

    internal const string RolloutVerifier = "existing-registration-rollout-verifier-fixture-0123456789";

    internal static string Authorization(string client, string scopes, string callback) =>
        QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = client, ["redirect_uri"] = callback, ["response_type"] = "code", ["scope"] = scopes,
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(RolloutVerifier))),
        });

    internal static async Task Denied(HttpClient browser, string authorization)
    {
        using var response = await browser.GetAsync(authorization);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var query = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        Assert.Equal("access_denied", query["error"].ToString());
        Assert.False(query.ContainsKey("code"));
    }

    internal static Task<HttpResponseMessage> Form(HttpClient browser, string path, params (string Key, string Value)[] fields)
        => Form(browser, path, path, fields);

    internal static async Task<HttpResponseMessage> Form(HttpClient browser, string path, string tokenPage,
        params (string Key, string Value)[] fields)
    {
        using var page = await browser.GetAsync(tokenPage);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var hidden = Regex.Match(await page.Content.ReadAsStringAsync(),
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(hidden.Success);
        using var form = new FormUrlEncodedContent(fields.Append(("__RequestVerificationToken", hidden.Groups[1].Value))
            .Select(field => new KeyValuePair<string, string>(field.Item1, field.Item2)));
        return await browser.PostAsync(path, form);
    }

    private sealed class Mailbox : IEmailSender
    {
        internal ConcurrentDictionary<string, string> Tokens { get; } = new();
        public Task SendEmailConfirmationAsync(string email, string token, CancellationToken ct)
        {
            Tokens[email] = token;
            return Task.CompletedTask;
        }
        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct) => throw new NotSupportedException();
        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => throw new NotSupportedException();
    }
}
