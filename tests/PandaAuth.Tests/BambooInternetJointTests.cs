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
using Xunit;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed class BambooInternetJointTests
{
    [PostgresFact]
    public Task PublicRegistrationOpensWorkspaceAndInvitedAccountJoinsAfterConsent() => RunJointAsync(unified: false);

    [PostgresFact]
    public Task ExistingPlatformAccountOpensBambooOnlyAfterConsent() => RunJointAsync(unified: true);

    private async Task RunJointAsync(bool unified)
    {
        const string issuer = "https://auth.pandacloud.cc/";
        const string bambooOrigin = "https://bamboo.pandacloud.cc";
        const string client = "bamboo-joint";
        const string secret = "synthetic-bamboo-joint-test-registration-secret";
        const string address = "new-bamboo-account@example.test";
        var bambooDb = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("BAMBOO_INTERNET_TEST_POSTGRES"));
        if (bambooDb.Host != "127.0.0.1" || bambooDb.Database != "bamboo_goal_internet" ||
            bambooDb.Username != "bamboo_goal_runtime")
            throw new InvalidOperationException("Set the isolated Bamboo workspace fixture database.");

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
            ["Auth:EmailLogin:PublicEnabled"] = "true",
            ["Profile:CurrentVerifiedEmailClients"] = client,
            [PublicRegistrationController.EnabledConfiguration] = "true",
        });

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

        var directory = Directory.CreateTempSubdirectory("bamboo-auth-joint-");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "index.html"), "<title>Bamboo joint fixture</title>");
            using var backchannel = AuthClient(false);
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
            builder.WebHost.UseTestServer();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Knowledge"] = bambooDb.ConnectionString,
                ["Knowledge:Frontend"] = directory.FullName, ["Knowledge:KeyPath"] = directory.FullName,
                ["Knowledge:ClientId"] = client, ["Knowledge:ClientSecret"] = secret,
                ["Knowledge:VerifyCurrentInvitationEmail"] = "true",
            });
            builder.Services.PostConfigure<Microsoft.Extensions.Http.HttpClientFactoryOptions>(
                "BambooInvitationIdentity", options => options.HttpMessageHandlerBuilderActions.Add(
                    handler => handler.PrimaryHandler = auth.Host.Server.CreateHandler()));
            builder.Services.PostConfigure<OpenIdConnectOptions>("PandaAuth", options =>
            {
                options.Backchannel = backchannel;
                options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                    issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                    new HttpDocumentRetriever(backchannel));
            });
            var factory = typeof(BambooHost::Program).Assembly.GetType("InternetKnowledgeHost", throwOnError: true)!;
            await using var bamboo = (WebApplication)factory.GetMethod("Build", BindingFlags.NonPublic | BindingFlags.Static)!
                .Invoke(null, [builder])!;
            await bamboo.StartAsync();
            using var owner = BambooClient();
            using var invitee = BambooClient();
            using var ownerAuth = AuthClient(true);
            using var inviteeAuth = AuthClient(true);
            if (unified)
            {
                await SignInExistingAsync(ownerAuth);
                using var loggedOut = await MutateAsync(owner, HttpMethod.Post, "/account/logout", new { });
                loggedOut.EnsureSuccessStatusCode();
                using var anonymous = await owner.GetAsync("/api/internet/session");
                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

                using var freshAuth = AuthClient(true);
                await SignInExistingAsync(freshAuth);
                using var opened = await MutateAsync(owner, HttpMethod.Post, "/api/internet/workspaces/personal", new { });
                opened.EnsureSuccessStatusCode();
                var session = await owner.GetFromJsonAsync<JsonElement>("/api/internet/session");
                Assert.Equal(auth.UserId, session.GetProperty("subject").GetString());
                Assert.False(session.GetProperty("needsOpening").GetBoolean());
                Assert.Single(session.GetProperty("workspaces").EnumerateArray());
            }
            else
            {
                const string inviteeAddress = "bamboo-invited@example.test";
                var workspace = await RegisterAsync(owner, ownerAuth, address);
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
                using var authorization = await authBrowser.GetAsync(challenge.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
                var loginUri = new Uri(authBrowser.BaseAddress!, authorization.Headers.Location!);
                Assert.Equal("/account/login", loginUri.AbsolutePath);
                using var page = await authBrowser.GetAsync(loginUri);
                page.EnsureSuccessStatusCode();
                var html = await page.Content.ReadAsStringAsync();
                Assert.Contains(@"action=""/account/login/email""", html, StringComparison.Ordinal);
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

            static async Task<HttpResponseMessage> MutateAsync(HttpClient browser, HttpMethod method, string path, object body)
            {
                var token = (await browser.GetFromJsonAsync<JsonElement>("/api/internet/antiforgery")).GetProperty("token").GetString();
                using var request = new HttpRequestMessage(method, path) { Content = JsonContent.Create(body) };
                request.Headers.Add("X-CSRF-TOKEN", token);
                return await browser.SendAsync(request);
            }

            async Task<Guid> RegisterAsync(HttpClient browser, HttpClient authBrowser, string address)
            {
                var token = (await browser.GetFromJsonAsync<JsonElement>("/account/registration-form")).GetProperty("token").GetString();
                using var signup = new HttpRequestMessage(HttpMethod.Post, "/account/register");
                signup.Headers.Add("X-CSRF-TOKEN", token);
                using var challenge = await browser.SendAsync(signup);
                Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
                using var authorization = await authBrowser.GetAsync(challenge.Headers.Location);
                Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
                using var registrationPage = await authBrowser.GetAsync(authorization.Headers.Location);
                registrationPage.EnsureSuccessStatusCode();
                var html = await registrationPage.Content.ReadAsStringAsync();
                Assert.Contains("<title>Bamboo</title>", html, StringComparison.Ordinal);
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
                Assert.Equal("/documents", callback.Headers.Location?.OriginalString);
                var session = await browser.GetFromJsonAsync<JsonElement>("/api/internet/session");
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
            BaseAddress = new Uri(issuer), HandleCookies = cookies, AllowAutoRedirect = false,
        });
    }

}
