using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationCohortProtocolTests
{
    private const string Issuer = "https://cohort-rollout.example.test/";
    private const string Client = PublicRegistrationPolicy.CanaryClientId;
    private const string Callback = "https://knowledge-rollout.example.test/callback/pandaauth";
    private const string ExistingClient = "existing-member-fixture";
    private const string ExistingCallback = "https://existing.example.test/callback";
    private const string Section = "Auth:PublicRegistrationCanary:";

    [PostgresFact]
    public async Task Strict_cohort_checks_authorization_and_exchange_after_restart_without_changing_legacy_access()
    {
        const string alice = "enrolled-alice@example.test";
        const string bob = "enrolled-bob@example.test";
        const string historical = "historical-cohort@example.test";
        const string excluded = "excluded-cohort@example.test";
        var settings = new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Issuer, ["Auth:HttpsRequired"] = "true",
            [Section + "Issuer"] = Issuer, [Section + "ClientId"] = Client,
            [Section + "Enabled"] = "false", [Section + "RequireCohortForSignIn"] = "true",
            [Section + "AllowedEmails:0"] = alice, [Section + "AllowedEmails:1"] = bob,
            [Section + "AllowedEmails:2"] = historical,
        };
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: settings, environmentName: Environments.Production);
        await fixture.RegisterClientAsync(Client, callbackUri: new Uri(Callback));
        await fixture.RegisterClientAsync(ExistingClient, callbackUri: new Uri(ExistingCallback));
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var subjects = new Dictionary<string, string>();
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            foreach (var email in new[] { alice, bob, historical, excluded })
            {
                var user = new PandaUser
                {
                    UserName = email, Email = email, EmailConfirmed = true, RegisterChannel = RegisterChannel.Email,
                    IsPublicSelfRegistered = email != historical,
                };
                Assert.True((await users.CreateAsync(user, password)).Succeeded);
                subjects.Add(email, user.Id);
            }
        }
        using var initial = await SignIn(fixture.Host, historical);
        var request = Authorization(Client, "openid", Callback);
        await Denied(initial, request);
        using var outsider = await SignIn(fixture.Host, excluded);
        await Denied(outsider, request);
        await VerifyIssuedSubject(await Code(initial, ExistingClient, ExistingCallback), initial,
            ExistingClient, ExistingCallback, subjects[historical]);
        using var first = await SignIn(fixture.Host, alice);
        using var second = await SignIn(fixture.Host, bob);
        await Denied(first, Authorization(Client, "openid profile", Callback));
        var preservedCode = await Code(first, Client, Callback);
        var revokedCode = await Code(second, Client, Callback);
        await fixture.Host.DisposeAsync();

        settings.Remove(Section + "AllowedEmails:1");
        await using (var restarted = new SecurityProtocolFixture.Factory(fixture.ConnectionString, null, settings, Environments.Production))
        {
            using var browser = Browser(restarted);
            using var form = Exchange(revokedCode, Client, Callback);
            using var rejected = await browser.PostAsync("/connect/token", form);
            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
            using var error = JsonDocument.Parse(await rejected.Content.ReadAsStringAsync());
            Assert.Equal("invalid_grant", error.RootElement.GetProperty("error").GetString());
            Assert.Equal("此账号无权访问该应用。", error.RootElement.GetProperty("error_description").GetString());

            await VerifyIssuedSubject(preservedCode, browser, Client, Callback, subjects[alice]);
            using var revoked = await SignIn(restarted, bob);
            await Denied(revoked, request);
            using var retained = await SignIn(restarted, alice);
            await VerifyIssuedSubject(await Code(retained, Client, Callback), retained, Client, Callback, subjects[alice]);
            using var legacy = await SignIn(restarted, historical);
            await VerifyIssuedSubject(await Code(legacy, ExistingClient, ExistingCallback), legacy,
                ExistingClient, ExistingCallback, subjects[historical]);
            using var register = await browser.GetAsync("/account/register");
            Assert.Equal(HttpStatusCode.NotFound, register.StatusCode);
        }

        settings.Remove(Section + "AllowedEmails:0");
        settings.Remove(Section + "AllowedEmails:2");
        await using var empty = new SecurityProtocolFixture.Factory(fixture.ConnectionString, null, settings, Environments.Production);
        using var emptyAlice = await SignIn(empty, alice);
        await Denied(emptyAlice, request);

        async Task<HttpClient> SignIn(SecurityProtocolFixture.Factory host, string email)
        {
            var browser = Browser(host);
            try
            {
                using var login = await Form(browser, "/account/login", ("UserName", email), ("Password", password), ("ReturnUrl", "/me/"));
                Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
                return browser;
            }
            catch { browser.Dispose(); throw; }
        }
    }

    private static HttpClient Browser(SecurityProtocolFixture.Factory host) => host.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri(Issuer), AllowAutoRedirect = false, HandleCookies = true,
    });

    private static async Task<string> Code(HttpClient browser, string client, string callback)
    {
        using var start = await browser.GetAsync(Authorization(client, "openid", callback));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var code = QueryHelpers.ParseQuery(start.Headers.Location!.Query)["code"].ToString();
        Assert.NotEmpty(code);
        return code;
    }

    private static FormUrlEncodedContent Exchange(string code, string client, string callback) => new(new Dictionary<string, string>
    {
        ["client_id"] = client, ["client_secret"] = SecurityProtocolFixture.Secret, ["grant_type"] = "authorization_code",
        ["code"] = code, ["code_verifier"] = RolloutVerifier, ["redirect_uri"] = callback,
    });

    private static async Task VerifyIssuedSubject(string code, HttpClient browser, string client, string callback, string subject)
    {
        using var form = Exchange(code, client, callback);
        using var result = await browser.PostAsync("/connect/token", form);
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        using var payload = JsonDocument.Parse(await result.Content.ReadAsStringAsync());
        var token = new JsonWebToken(payload.RootElement.GetProperty("id_token").GetString()!);
        Assert.Equal(Issuer, token.Issuer);
        Assert.Equal(subject, token.Subject);
    }
}
