using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using Xunit.Abstractions;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationCanaryTests(ITestOutputHelper receipt)
{
    private const string Issuer = "https://auth-rollout.example.test/";
    private const string Client = PublicRegistrationPolicy.CanaryClientId;
    private const string Callback = "https://knowledge-rollout.example.test/callback/pandaauth";
    private const string Alice = "approved-alice@example.test";
    private const string Bob = "approved-bob@example.test";
    private const string Canary = "Auth:PublicRegistrationCanary:";

    [Fact]
    public void Rejects_unsafe_canary_configuration()
    {
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Production,
            DisableDefaults = true,
        }).Environment;
        foreach (var (key, value) in new (string, string?)[]
        {
            (Canary + "Issuer", "https://unexpected.example.test/"),
            (Canary + "ClientId", PandaAuthAdminApi.ClientId),
            (Canary + "AllowedEmails:0", null), (Canary + "AllowedEmails:1", null),
            (Canary + "AllowedEmails:1", Alice.ToUpperInvariant()),
            ("Email:NotifyClientCertificateFile", null),
            ("Email:NotifyUrls", "https://notify.example.test/,http://notify.example.test/"),
            ("Auth:PublicRegistrationPilot", "true"),
        })
        {
            var settings = Settings("synthetic-client.pfx", "https://notify.example.test/");
            if (value is null && key.Contains("AllowedEmails", StringComparison.Ordinal))
                settings.Remove(Canary + (key.EndsWith(":0") ? "AllowedEmails:1" : "AllowedEmails:0"));
            settings[key] = value;
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
            Assert.Throws<InvalidOperationException>(() => PublicRegistrationPolicy.Load(configuration, environment));
        }
    }

    [NotifyCanaryFact]
    public async Task Real_notify_mail_whitelist_limits_signals_and_closed_restart()
    {
        const string excluded = "outside-cohort@example.test";
        const string historical = "existing-email@example.test";
        var settings = Settings(Required("PANDA_CANARY_NOTIFY_CERT"), Required("PANDA_CANARY_NOTIFY_URL"));
        settings["Email:NotifyClientCertificatePasswordFile"] = Required("PANDA_CANARY_NOTIFY_PASS");
        settings["Email:NotifyServerCaFile"] = Required("PANDA_CANARY_NOTIFY_CA");
        settings["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var signals = new Signals();
        void Configure(IServiceCollection services) => services.AddSingleton<ILoggerProvider>(signals);
        await using var fixture = await SecurityProtocolFixture.CreateAsync(Configure,
            settings.ToDictionary(item => item.Key, item => item.Value!), environmentName: Environments.Production);
        await fixture.RegisterClientAsync(Client, callbackUri: new Uri(Callback));
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await fixture.EnableTotpAsync();
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        string historicalId;
        using (var scope = fixture.Host.Services.CreateScope())
        {
            Assert.IsType<NotifyEmailSender>(scope.ServiceProvider.GetRequiredService<IEmailSender>());
            await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
            await CloudControlRegistration.ApplyOnlyAsync(scope.ServiceProvider, new AuthOptions
            {
                Issuer = PandaMadeScopes.CloudIssuer, CloudControl = new() { Enabled = true },
            });
            var existing = new PandaUser { UserName = historical, Email = historical, RegisterChannel = RegisterChannel.Email, EmailConfirmed = true };
            Assert.True((await scope.ServiceProvider.GetRequiredService<UserService>().CreateAsync(existing, password)).Succeeded);
            historicalId = existing.Id;
        }
        using var mailbox = new HttpClient { BaseAddress = new Uri(Required("PANDA_CANARY_MAILBOX")) };
        var subjects = new Dictionary<string, string>();
        using (var browser = Browser(fixture.Host))
        {
            using var adminEntry = await browser.GetAsync("/account/login");
            Assert.DoesNotContain("注册 PandaAccount", await adminEntry.Content.ReadAsStringAsync());
            using var knowledgeEntry = await browser.GetAsync(QueryHelpers.AddQueryString("/account/login",
                "returnUrl", Authorization(Client, "openid", Callback)));
            Assert.Contains("注册 PandaAccount", await knowledgeEntry.Content.ReadAsStringAsync());

            using var blockedEmail = await Form(browser, "/account/register", ("Email", excluded));
            Assert.Equal(HttpStatusCode.OK, blockedEmail.StatusCode);
            foreach (var address in new[] { Alice, Bob })
            {
                using var requested = await Form(browser, "/account/register", ("Email", address == Alice ? address.ToUpperInvariant() : address));
                Assert.Equal(blockedEmail.StatusCode, requested.StatusCode);
                var code = await MailCode(address);
                using var confirmed = await Form(browser, "/account/register/confirm", ("Email", address), ("Token", code), ("Password", password));
                Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);
            }
            await using (var db = fixture.Context())
            {
                Assert.False(db.Users.Any(user => user.NormalizedEmail == excluded.ToUpperInvariant()));
                foreach (var address in new[] { Alice, Bob })
                {
                    var user = db.Users.Single(user => user.NormalizedEmail == address.ToUpperInvariant());
                    Assert.True(user.IsPublicSelfRegistered && user.EmailConfirmed);
                    subjects.Add(address, user.Id);
                }
            }

            // Same-account attempts are neutral; IP attempts get a retry response. Neither touches login budgets.
            for (var i = 0; i < 3; i++)
            {
                using var neutral = await Form(browser, "/account/register", ("Email", Alice));
                Assert.Equal(HttpStatusCode.OK, neutral.StatusCode);
            }
            using var throttled = await Form(browser, "/account/register", ("Email", excluded));
            Assert.Equal(HttpStatusCode.TooManyRequests, throttled.StatusCode);
            Assert.Equal(TimeSpan.FromSeconds(60), throttled.Headers.RetryAfter?.Delta);
            using var existingLogin = await VerifyLogin(fixture.Host, Alice, subjects[Alice], Client, Callback);
        }
        Assert.Equal(new[] { 52201, 52202 }, signals.Ids.Order());
        Assert.Equal(2, (await Messages()).Length);
        receipt.WriteLine("PASS: Production-shaped allowlist, two delivered SMTP messages, account/IP throttling, and login budget isolation");
        await fixture.Host.DisposeAsync();

        settings[Canary + "Enabled"] = "false";
        settings.Remove(Canary + "AllowedEmails:0");
        settings.Remove(Canary + "AllowedEmails:1");
        await using (var closed = Host(settings))
        {
            using var anon = Browser(closed);
            foreach (var path in new[] { "/account/register", "/account/register/confirm" })
            {
                using var page = await anon.GetAsync(path);
                Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
            }
            foreach (var address in new[] { Alice, Bob })
            {
                using var browser = await VerifyLogin(closed, address, subjects[address], Client, Callback);
                foreach (var request in new[]
                {
                    CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.CloudConsoleWeb, [CloudControlScopes.ResourcesRead]),
                    CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.CloudOperationWeb, [CloudControlScopes.SummaryRead]),
                    CloudControlProtocolTests.Fixture.AuthorizationRequest(FirstPartyClients.FleetAdminWeb, ["fleet.read"]),
                    Authorization(PandaAuthAdminApi.ClientId, "openid " + PandaAuthAdminApi.Scope, "http://localhost/callback"),
                })
                    await Denied(browser, request);
            }
            using var legacy = await VerifyLogin(closed, historical, historicalId, FirstPartyClients.MeWeb,
                "https://fixture.invalid/" + FirstPartyClients.MeWeb + "/callback", "openid profile", "existing-fixture-secret");
            using var admin = Browser(closed);
            var tokens = await fixture.IssueAsync(admin, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope);
            Assert.Equal(HttpStatusCode.OK, await SecurityProtocolFixture.ReadAdminAsync(admin, tokens.GetProperty("access_token").GetString()!));
        }
        receipt.WriteLine("PASS: closed Production-shaped issuer kept both public subjects, legacy Email, TOTP admin, and 8 management denials");

        settings[Canary + "Enabled"] = "true";
        settings[Canary + "AllowedEmails:0"] = "transport-failure@example.test";
        settings["Email:NotifyUrl"] = "https://127.0.0.1:1";
        await using (var unavailable = Host(settings))
        {
            using var browser = Browser(unavailable);
            using var neutral = await Form(browser, "/account/register", ("Email", settings[Canary + "AllowedEmails:0"]!));
            Assert.Equal(HttpStatusCode.OK, neutral.StatusCode);
        }
        Assert.Equal(new[] { 52201, 52202, 52203 }, signals.Ids.Order());
        await File.WriteAllLinesAsync(Required("PANDA_CANARY_SIGNAL_FILE"), signals.Ids.Order().Select(id => id.ToString()));
        receipt.WriteLine("PASS: Notify transport failure preserved a neutral response and emitted a distinct alert signal");

        SecurityProtocolFixture.Factory Host(Dictionary<string, string?> config) =>
            new(fixture.ConnectionString, Configure, config.ToDictionary(item => item.Key, item => item.Value!), Environments.Production);

        async Task<HttpClient> VerifyLogin(SecurityProtocolFixture.Factory host, string email, string subject,
            string client, string callback, string scopes = "openid", string secret = SecurityProtocolFixture.Secret)
        {
            var browser = Browser(host);
            try
            {
                using var login = await Form(browser, "/account/login", ("UserName", email), ("Password", password), ("ReturnUrl", "/me/"));
                Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
                using var start = await browser.GetAsync(Authorization(client, scopes, callback));
                Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
                var code = QueryHelpers.ParseQuery(start.Headers.Location!.Query)["code"].ToString();
                Assert.NotEmpty(code);
                using var exchange = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["client_id"] = client, ["client_secret"] = secret, ["grant_type"] = "authorization_code",
                    ["code"] = code, ["code_verifier"] = RolloutVerifier, ["redirect_uri"] = callback,
                });
                using var result = await browser.PostAsync("/connect/token", exchange);
                Assert.Equal(HttpStatusCode.OK, result.StatusCode);
                using var payload = JsonDocument.Parse(await result.Content.ReadAsStringAsync());
                var token = new JsonWebToken(payload.RootElement.GetProperty("id_token").GetString()!);
                Assert.Equal(Issuer, token.Issuer);
                Assert.Equal(subject, token.Subject);
                return browser;
            }
            catch { browser.Dispose(); throw; }
        }

        async Task<JsonElement[]> Messages()
        {
            using var response = await mailbox.GetAsync("/api/v1/messages");
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            return json.RootElement.GetProperty("messages").EnumerateArray().Select(message => message.Clone()).ToArray();
        }

        async Task<string> MailCode(string address)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while (!timeout.IsCancellationRequested)
            {
                var messages = (await Messages()).Where(message => message.GetProperty("To").EnumerateArray().Any(to =>
                    string.Equals(address, to.GetProperty("Address").GetString(), StringComparison.OrdinalIgnoreCase))).ToArray();
                if (messages.Length > 0)
                {
                    var found = Assert.Single(messages);
                    using var body = JsonDocument.Parse(await mailbox.GetStringAsync("/api/v1/message/" +
                        found.GetProperty("ID").GetString(), timeout.Token));
                    var html = body.RootElement.GetProperty("HTML").GetString()!;
                    var match = Regex.Match(html, "word-break:break-all[^>]*>\\s*([A-Za-z0-9_-]+)\\s*</p>");
                    Assert.True(match.Success, "Received SMTP message must have a usable verification code.");
                    return match.Groups[1].Value;
                }
                await Task.Delay(300, timeout.Token);
            }
            throw new InvalidOperationException("SMTP verification message timed out.");
        }
    }

    private static HttpClient Browser(SecurityProtocolFixture.Factory host) => host.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri(Issuer), AllowAutoRedirect = false, HandleCookies = true,
    });

    private static Dictionary<string, string?> Settings(string certificate, string notify) => new()
    {
        ["Auth:Issuer"] = Issuer, ["Auth:HttpsRequired"] = "true", ["Email:Transport"] = "Notify",
        ["Email:NotifyTenantId"] = "t0000", ["Email:NotifyProducer"] = "panda-auth-server",
        ["Email:NotifyUrl"] = notify, ["Email:NotifyClientCertificateFile"] = certificate,
        [Canary + "Enabled"] = "true", [Canary + "Issuer"] = Issuer, [Canary + "ClientId"] = Client,
        [Canary + "AllowedEmails:0"] = Alice, [Canary + "AllowedEmails:1"] = Bob,
        [Canary + "IpPerMinute"] = "8", [Canary + "AccountPerMinute"] = "2",
        ["Auth:RateLimit:IpPerMinute"] = "10", ["Auth:RateLimit:AccountPerMinute"] = "4",
    };

    private static string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing canary fixture setting " + name);

    private sealed class Signals : ILoggerProvider
    {
        internal ConcurrentQueue<int> Ids { get; } = new();
        public ILogger CreateLogger(string categoryName) => new Capture(Ids);
        public void Dispose() { }
        private sealed class Capture(ConcurrentQueue<int> ids) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;
            public void Log<TState>(LogLevel level, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                if (eventId.Id is >= 52201 and <= 52203) ids.Enqueue(eventId.Id);
            }
        }
    }


}

public sealed class NotifyCanaryFactAttribute : FactAttribute
{
    public NotifyCanaryFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_CANARY_NOTIFY_URL")) ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")))
            Skip = "Requires isolated Notify mTLS, Mailpit and PostgreSQL endpoints.";
    }
}
