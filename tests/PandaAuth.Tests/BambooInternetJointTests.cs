extern alias BambooHost;

using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Npgsql;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed class BambooInternetJointTests
{
    [PostgresFact]
    public Task PublicRegistrationOpensWorkspaceAndInvitedAccountJoinsAfterConsent() => RunJointAsync(unified: false);

    [PostgresFact]
    public Task ExistingPlatformAccountOpensBambooOnlyAfterConsent() => RunJointAsync(unified: true);

    [PostgresFact]
    public Task BambooRegistrationSharesLoginButNeverReplaysOpeningReceiptToAccount() =>
        RunJointAsync(unified: true, registrationOnly: true);

    private async Task RunJointAsync(bool unified, bool registrationOnly = false)
    {
        const string issuer = "https://auth.pandacloud.cc/";
        const string accountOrigin = "https://account.pandacloud.cc/";
        const string bambooOrigin = "https://bamboo.pandacloud.cc";
        var client = unified ? "bamboo-web" : "bamboo-joint";
        const string me = "panda-account-web";
        var meLogout = new Uri("https://account.pandacloud.cc/me/callback/logout/pandaauth");
        const string secret = "synthetic-bamboo-joint-test-registration-secret";
        const string address = "new-bamboo-account@example.test";
        var bambooDb = FixtureDatabase();

        var mail = new PublicRegistrationProtocolTests.RegistrationMail();
        await using var auth = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer, ["Auth:HttpsRequired"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = unified.ToString(),
            ["Auth:EmailLogin:PublicEnabled"] = (!unified).ToString(),
            ["Auth:EmailLogin:BambooWebEnabled"] = unified.ToString(),
            ["Auth:EmailLogin:AccountWebEnabled"] = unified.ToString(),
            [LoginSessionService.AccountSsoKey] = unified.ToString(),
            [PandaAuthSessionApi.SharedLogoutEnabled] = unified.ToString(),
            ["Profile:CurrentVerifiedEmailClients"] = client,
            [PublicRegistrationController.EnabledConfiguration] = "true",
        });

        if (unified) await auth.RegisterClientAsync(me, publicClient: true, logoutUri: meLogout);
        await RegisterAsync(auth, client, secret);

        var directory = Directory.CreateTempSubdirectory("bamboo-auth-joint-");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "index.html"), "<title>Bamboo joint fixture</title>");
            using var backchannel = AuthClient(false);
            var faults = new SessionFaults();
            await using var bamboo = BuildHost(auth, bambooDb, client, secret, unified, directory.FullName,
                directory.FullName, backchannel, faults);
            await bamboo.StartAsync();
            using var owner = BambooClient();
            using var invitee = BambooClient();
            using var ownerAuth = AuthClient(true);
            using var inviteeAuth = AuthClient(true);
            if (registrationOnly)
            {
                var workspace = await RegisterAsync(owner, ownerAuth, address);
                var account = await auth.IssueAsync(ownerAuth, me, "openid email", silent: true, tokenClient: backchannel);
                var token = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(account.GetProperty("id_token").GetString());
                Assert.False(token.TryGetClaim(PandaAuthPublicRegistration.ResultClaim, out _));
                var session = await owner.GetFromJsonAsync<JsonElement>("/api/internet/session");
                Assert.Equal(token.Subject, session.GetProperty("subject").GetString());
                var opened = Assert.Single(session.GetProperty("workspaces").EnumerateArray());
                Assert.Equal(workspace, opened.GetProperty("id").GetGuid());
                Assert.False(opened.GetProperty("isTeam").GetBoolean());
            }
            else if (unified)
            {
                await SignInExistingAsync(ownerAuth);
                var firstMe = await auth.IssueAsync(ownerAuth, me, "openid email", silent: true, tokenClient: backchannel);
                faults.Unavailable = true;
                using var unavailable = await owner.GetAsync("/api/internet/session");
                Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
                faults.Unavailable = false;
                faults.MissingAcknowledgment = true;
                using var unconfirmed = await MutateAsync(owner, HttpMethod.Post, "/account/logout", new { });
                Assert.Equal(HttpStatusCode.ServiceUnavailable, unconfirmed.StatusCode);
                Assert.False(unconfirmed.Headers.Contains("X-Panda-Sso-Revoked"));
                faults.MissingAcknowledgment = false;
                using var retry = await owner.GetAsync("/api/internet/session");
                Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
                using var loggedOut = await MutateAsync(owner, HttpMethod.Post, "/account/logout", new { });
                loggedOut.EnsureSuccessStatusCode();
                Assert.Equal("1", Assert.Single(loggedOut.Headers.GetValues("X-Panda-Sso-Revoked")));
                using var anonymous = await owner.GetAsync("/api/internet/session");
                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

                using var userinfo = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
                userinfo.Headers.Authorization = new("Bearer", firstMe.GetProperty("access_token").GetString());
                using var refused = await backchannel.SendAsync(userinfo);
                Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);

                using var freshAuth = AuthClient(true);
                await SignInExistingAsync(freshAuth);
                using var opened = await MutateAsync(owner, HttpMethod.Post, "/api/internet/workspaces/personal", new { }, auth.UserId);
                opened.EnsureSuccessStatusCode();
                var session = await owner.GetFromJsonAsync<JsonElement>("/api/internet/session");
                Assert.Equal(auth.UserId, session.GetProperty("subject").GetString());
                Assert.False(session.GetProperty("needsOpening").GetBoolean());
                Assert.Single(session.GetProperty("workspaces").EnumerateArray());
                var secondMe = await auth.IssueAsync(freshAuth, me, "openid email", silent: true, tokenClient: backchannel);
                var hint = secondMe.GetProperty("id_token").GetString()!;
                using var ended = await freshAuth.GetAsync("/connect/logout?client_id=" + me +
                    "&post_logout_redirect_uri=" + Uri.EscapeDataString(meLogout.AbsoluteUri) +
                    "&id_token_hint=" + Uri.EscapeDataString(hint));
                Assert.Equal(HttpStatusCode.Redirect, ended.StatusCode);
                Assert.Equal(meLogout, ended.Headers.Location);
                using var staleSession = await owner.GetAsync("/api/internet/session");
                Assert.Equal(HttpStatusCode.Unauthorized, staleSession.StatusCode);
            }
            else
            {
                const string inviteeAddress = "bamboo-invited@example.test";
                var workspace = await RegisterAsync(owner, ownerAuth, address);
                using var denied = await MutateAsync(owner, HttpMethod.Post, $"/api/internet/workspaces/{workspace}/invitations",
                    new { email = inviteeAddress, role = "reader" });
                Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                // Match Bamboo's isolated team fixture. Only the fixture migration role can set the marker.
                var migration = new NpgsqlConnectionStringBuilder(bambooDb.ConnectionString)
                    { Username = "bamboo_goal_migration", SearchPath = "knowledge_pilot" };
                await using (var connection = new NpgsqlConnection(migration.ConnectionString))
                {
                    await connection.OpenAsync();
                    await using var seed = new NpgsqlCommand("INSERT INTO internet_team_workspaces VALUES ($1)", connection);
                    seed.Parameters.AddWithValue(workspace);
                    Assert.Equal(1, await seed.ExecuteNonQueryAsync());
                }
                using var invitation = await MutateAsync(owner, HttpMethod.Post, $"/api/internet/workspaces/{workspace}/invitations",
                    new { email = inviteeAddress, role = "reader" });
                invitation.EnsureSuccessStatusCode();
                var invite = await invitation.Content.ReadFromJsonAsync<JsonElement>();
                var personal = await RegisterAsync(invitee, inviteeAuth, inviteeAddress);
                Assert.NotEqual(workspace, personal);
                using var joined = await MutateAsync(invitee, HttpMethod.Post, "/api/internet/invitations/accept",
                    new { token = invite.GetProperty("token").GetString() });
                joined.EnsureSuccessStatusCode();
                var session = await invitee.GetFromJsonAsync<JsonElement>("/api/internet/session");
                var member = Assert.Single(session.GetProperty("workspaces").EnumerateArray(),
                    item => item.GetProperty("id").GetGuid() == workspace);
                Assert.Equal("reader", member.GetProperty("role").GetString());

                using var secondInvitation = await MutateAsync(owner, HttpMethod.Post,
                    $"/api/internet/workspaces/{workspace}/invitations", new { email = inviteeAddress, role = "reader" });
                secondInvitation.EnsureSuccessStatusCode();
                var oldInvite = await secondInvitation.Content.ReadFromJsonAsync<JsonElement>();
                using (var scope = auth.Host.Services.CreateScope())
                {
                    var users = scope.ServiceProvider.GetRequiredService<UserService>();
                    var account = (await users.FindByEmailAsync(inviteeAddress))!;
                    account.Email = "bamboo-replacement@example.test";
                    account.SecurityStamp = Guid.NewGuid().ToString();
                    Assert.True((await users.UpdateAsync(account)).Succeeded);
                }
                using var stale = await MutateAsync(invitee, HttpMethod.Post, "/api/internet/invitations/accept",
                    new { token = oldInvite.GetProperty("token").GetString() });
                Assert.Equal(HttpStatusCode.PreconditionRequired, stale.StatusCode);
            }

            async Task SignInExistingAsync(HttpClient authBrowser)
            {
                using var challenge = await owner.GetAsync("/account/login");
                Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
                Assert.Equal((unified ? accountOrigin : issuer) + "connect/authorize",
                    challenge.Headers.Location!.GetLeftPart(UriPartial.Path));
                using var authorization = await authBrowser.GetAsync(challenge.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
                var loginUri = new Uri(authBrowser.BaseAddress!, authorization.Headers.Location!);
                Assert.Equal("/account/login", loginUri.AbsolutePath);
                using var page = await authBrowser.GetAsync(loginUri);
                page.EnsureSuccessStatusCode();
                var html = await page.Content.ReadAsStringAsync();
                Assert.Contains(@"action=""/login?flow=email""", html, StringComparison.Ordinal);
                using var login = await authBrowser.PostAsync("/account/login/email", PublicRegistrationProtocolTests.Form(
                    ("Continuation", Field(html, "Continuation")), ("UserName", "security-admin@example.test"),
                    ("Password", auth.AdminPassword), ("__RequestVerificationToken", Field(html, "__RequestVerificationToken"))));
                Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
                using var grant = await authBrowser.GetAsync(login.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, grant.StatusCode);
                using var callback = await owner.GetAsync(grant.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
                Assert.Equal("/documents", callback.Headers.Location?.OriginalString);
                var session = await owner.GetFromJsonAsync<JsonElement>("/api/internet/session");
                Assert.Equal(auth.UserId, session.GetProperty("subject").GetString());
                Assert.True(session.GetProperty("needsOpening").GetBoolean());
                Assert.Empty(session.GetProperty("workspaces").EnumerateArray());
            }

            HttpClient BambooClient() => new(new CookieContainerHandler
            {
                InnerHandler = bamboo.GetTestServer().CreateHandler(),
            }) { BaseAddress = new Uri(bambooOrigin) };

            static async Task<HttpResponseMessage> MutateAsync(HttpClient browser, HttpMethod method, string path, object body, string? expected = null)
            {
                var token = (await browser.GetFromJsonAsync<JsonElement>("/api/internet/antiforgery")).GetProperty("token").GetString();
                using var request = new HttpRequestMessage(method, path) { Content = JsonContent.Create(body) };
                request.Headers.Add("X-CSRF-TOKEN", token);
                if (expected is not null) request.Headers.Add("X-Expected-Subject", expected);
                return await browser.SendAsync(request);
            }

            async Task<Guid> RegisterAsync(HttpClient browser, HttpClient authBrowser, string address)
            {
                var token = (await browser.GetFromJsonAsync<JsonElement>("/account/registration-form")).GetProperty("token").GetString();
                using var signup = new HttpRequestMessage(HttpMethod.Post, "/account/register");
                signup.Headers.Add("X-CSRF-TOKEN", token);
                using var challenge = await browser.SendAsync(signup);
                Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
                Assert.Equal((unified ? accountOrigin : issuer) + "connect/authorize",
                    challenge.Headers.Location!.GetLeftPart(UriPartial.Path));
                using var authorization = await authBrowser.GetAsync(challenge.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
                using var registrationPage = await authBrowser.GetAsync(authorization.Headers.Location);
                registrationPage.EnsureSuccessStatusCode();
                var html = await registrationPage.Content.ReadAsStringAsync();
                Assert.Contains(unified ? "<title>Panda Account | Panda Labs</title>" : "<title>Bamboo</title>",
                    html, StringComparison.Ordinal);
                if (unified) Assert.Contains("href=\"/connect/authorize?", html, StringComparison.Ordinal);
                Assert.DoesNotContain("/account/brand/pandaauth-logo-horizontal.png", html, StringComparison.Ordinal);
                using var sent = await authBrowser.PostAsync("/account/public/register/send", PublicRegistrationProtocolTests.Form(
                    ("Intent", Field(html, "Intent")), ("Email", address),
                    ("__RequestVerificationToken", Field(html, "__RequestVerificationToken"))));
                sent.EnsureSuccessStatusCode();
                var verification = await sent.Content.ReadAsStringAsync();
                Assert.Equal(address, mail.Address);
                using var verified = await authBrowser.PostAsync("/account/public/register/complete", PublicRegistrationProtocolTests.Form(
                    ("Intent", Field(verification, "Intent")), ("Challenge", Field(verification, "Challenge")),
                    ("Proof", mail.Proof!), ("Password", "Synthetic!Password7890"),
                    ("__RequestVerificationToken", Field(verification, "__RequestVerificationToken"))));
                Assert.Equal(HttpStatusCode.Redirect, verified.StatusCode);
                using var grant = await authBrowser.GetAsync(verified.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, grant.StatusCode);
                using var callback = await browser.GetAsync(grant.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
                Assert.Equal(unified ? "/" : "/documents", callback.Headers.Location?.OriginalString);
                var session = await browser.GetFromJsonAsync<JsonElement>("/api/internet/session");
                if (unified)
                {
                    Assert.True(session.GetProperty("needsOpening").GetBoolean());
                    Assert.Empty(session.GetProperty("workspaces").EnumerateArray());
                    using var open = await MutateAsync(browser, HttpMethod.Post, "/api/internet/workspaces/personal",
                        new { }, session.GetProperty("subject").GetString());
                    open.EnsureSuccessStatusCode();
                    session = await browser.GetFromJsonAsync<JsonElement>("/api/internet/session");
                }
                Assert.False(session.GetProperty("needsOpening").GetBoolean());
                return Assert.Single(session.GetProperty("workspaces").EnumerateArray()).GetProperty("id").GetGuid();
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        HttpClient AuthClient(bool cookies) => auth.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(cookies && unified ? accountOrigin : issuer), HandleCookies = cookies, AllowAutoRedirect = false,
        });
    }

    private static NpgsqlConnectionStringBuilder FixtureDatabase()
    {
        var bambooDb = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("BAMBOO_INTERNET_TEST_POSTGRES"));
        var managed = new NpgsqlConnectionStringBuilder(bambooDb.ConnectionString) { Username = "fixture" };
        if (!(bambooDb.Host == "127.0.0.1" && bambooDb.Port is 43823 or 43824 ||
              PostgresTestBoundary.IsManagedFixture(managed)) || bambooDb.Database != "bamboo_goal_internet" ||
            bambooDb.Username != "bamboo_goal_runtime")
            throw new InvalidOperationException("Set the isolated Bamboo workspace fixture database.");

        return bambooDb;
    }

    private static async Task RegisterAsync(SecurityProtocolFixture auth, string client, string secret)
    {
        const string issuer = "https://auth.pandacloud.cc/";
        const string bambooOrigin = "https://bamboo.pandacloud.cc";
        const string registration = "Auth:PublicWebClientRegistration:";
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = issuer,
            ["ConnectionStrings:Migration"] = auth.ConnectionString,
            [registration + "Enabled"] = "true",
            [registration + "Kind"] = "product",
            [registration + "Database"] = new NpgsqlConnectionStringBuilder(auth.ConnectionString).Database,
            [registration + "ClientId"] = client, [registration + "ClientSecret"] = secret,
            [registration + "RedirectUri"] = bambooOrigin + "/callback/pandaauth",
            [registration + "PostLogoutRedirectUri"] = bambooOrigin + "/callback/logout/pandaauth",
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        Assert.Equal(0, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], config, environment, TextWriter.Null));
    }

    internal static async Task<WebApplication> BrowserHostAsync(SecurityProtocolFixture auth,
        string frontend, string keyPath, HttpClient backchannel, bool shared = true, bool entry = false)
    {
        const string client = "bamboo-web";
        const string secret = "synthetic-bamboo-joint-test-registration-secret";
        var database = FixtureDatabase();
        await RegisterAsync(auth, client, secret);
        return BuildHost(auth, database, client, secret, shared, frontend, keyPath, backchannel, new SessionFaults(), entry);
    }

    private static WebApplication BuildHost(SecurityProtocolFixture auth, NpgsqlConnectionStringBuilder bambooDb,
        string client, string secret, bool unified, string frontend, string keyPath, HttpClient backchannel, SessionFaults faults, bool entry = false)
    {
        const string issuer = "https://auth.pandacloud.cc/";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Knowledge"] = bambooDb.ConnectionString,
            ["Knowledge:Frontend"] = frontend, ["Knowledge:KeyPath"] = keyPath,
            ["Knowledge:ClientId"] = client, ["Knowledge:ClientSecret"] = secret,
            ["Knowledge:VerifyCurrentInvitationEmail"] = "true",
            ["Knowledge:AccountSsoEnabled"] = unified.ToString(),
            ["Knowledge:AccountBrowserEntryEnabled"] = entry ? "true" : null,
        });
        if (entry)
        {
            var endpoint = new Uri(Environment.GetEnvironmentVariable("PANDA_ENTRY_ACCOUNT_ORIGIN")
                ?? throw new InvalidOperationException("Managed Account entitlement fixture required."));
            Assert.Equal("127.0.0.1", endpoint.Host);
            Assert.Equal("http", endpoint.Scheme);
            builder.Configuration["Knowledge:EntitlementOrigin"] = endpoint.AbsoluteUri;
            builder.Configuration["Knowledge:EntitlementToken"] = Environment.GetEnvironmentVariable("PANDA_ENTRY_ACCOUNT_TOKEN");
            if (!unified)
                builder.Services.AddHttpClient("BambooEntitlement").AddHttpMessageHandler(() => new FirstReadUnavailable());
        }
        else if (unified)
        {
            builder.Configuration["Knowledge:EntitlementOrigin"] = "https://entitlement.example.invalid";
            builder.Configuration["Knowledge:EntitlementToken"] = FreePlan.Token;
            builder.Services.PostConfigure<Microsoft.Extensions.Http.HttpClientFactoryOptions>(
                "BambooEntitlement", options => options.HttpMessageHandlerBuilderActions.Add(
                    handler => handler.PrimaryHandler = new FreePlan()));
        }
        builder.Services.PostConfigure<Microsoft.Extensions.Http.HttpClientFactoryOptions>(
            "BambooInvitationIdentity", options => options.HttpMessageHandlerBuilderActions.Add(
                handler => handler.PrimaryHandler = new SessionTransport(auth.Host.Server.CreateHandler(), faults)));
        builder.Services.PostConfigure<OpenIdConnectOptions>("PandaAuth", options =>
        {
            options.Backchannel = backchannel;
            options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever(backchannel));
        });
        var factory = typeof(BambooHost::Program).Assembly.GetType("InternetKnowledgeHost", throwOnError: true)!;
        return (WebApplication)factory.GetMethod("Build", BindingFlags.NonPublic | BindingFlags.Static)!
            .Invoke(null, [builder])!;
    }

    // This fixture exercises Auth and the product only. The Account meter
    // and the real plan endpoint are exercised by the separate paired run.
    private sealed class FirstReadUnavailable : DelegatingHandler
    {
        private int _reads;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Interlocked.Increment(ref _reads) == 1
                ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))
                : base.SendAsync(request, cancellationToken);
    }

    private sealed class FreePlan : HttpMessageHandler
    {
        internal const string Token = "isolated-bamboo-entitlement-fixture-92";
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("https://entitlement.example.invalid/v1/bamboo/entitlement", request.RequestUri!.AbsoluteUri);
            Assert.Equal("Bearer " + Token, request.Headers.Authorization?.ToString());
            Assert.NotEmpty(Assert.Single(request.Headers.GetValues("X-Account-Subject")));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new { tier = "free", expiresAt = (DateTimeOffset?)null })
            });
        }
    }

    private sealed class SessionFaults
    {
        internal bool Unavailable;
        internal bool MissingAcknowledgment;
    }

    private sealed class SessionTransport(HttpMessageHandler inner, SessionFaults faults) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (faults.Unavailable && request.RequestUri?.AbsolutePath == "/connect/userinfo")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            if (faults.MissingAcknowledgment && request.RequestUri?.AbsolutePath == "/connect/logout")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Redirect)
                {
                    Headers = { Location = new Uri("https://bamboo.pandacloud.cc/callback/logout/pandaauth") },
                });
            return base.SendAsync(request, ct);
        }
    }
}
