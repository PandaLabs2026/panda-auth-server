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
    public async Task PublicRegistrationOpensWorkspaceThroughBothRealServers()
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
            });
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
            using var browser = new HttpClient(new CookieContainerHandler
            {
                InnerHandler = bamboo.GetTestServer().CreateHandler(),
            }) { BaseAddress = new Uri(bambooOrigin) };
            using var authBrowser = AuthClient(true);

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
            Assert.Single(session.GetProperty("workspaces").EnumerateArray());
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
