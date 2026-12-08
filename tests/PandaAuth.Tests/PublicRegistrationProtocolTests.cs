using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationProtocolTests
{
    [PostgresFact]
    public async Task NewAccountReceiptAppearsOnlyOnFirstIdentityToken()
    {
        var mail = new RegistrationMail();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string> { [PublicRegistrationController.EnabledConfiguration] = "true" });

        const string clientId = "registration-protocol-test";
        const string redirectUri = "http://localhost/callback";
        const string verifier = "public-registration-test-verifier-012345678901234567890";
        const string address = "new-public-account@example.test";
        await fixture.RegisterClientAsync(clientId);
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var client = (await apps.FindByClientIdAsync(clientId))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, client);
            descriptor.Properties[AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public");
            descriptor.Properties[AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(true);
            await apps.UpdateAsync(client, descriptor);
        }

        using var browser = fixture.Browser();
        var authorizeUrl = QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = clientId, ["redirect_uri"] = redirectUri, ["response_type"] = "code",
            ["scope"] = "openid email offline_access", ["state"] = "signup-state", ["nonce"] = "signup-nonce",
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            [PandaAuthPublicRegistration.IntentParameter] = PandaAuthPublicRegistration.IntentValue,
        });
        using var start = await browser.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        using var entry = await browser.GetAsync(start.Headers.Location);
        entry.EnsureSuccessStatusCode();
        var entryHtml = await entry.Content.ReadAsStringAsync();
        using var send = await browser.PostAsync("/account/public/register/send", Form(
            ("Intent", Field(entryHtml, "Intent")), ("Email", address),
            ("__RequestVerificationToken", Field(entryHtml, "__RequestVerificationToken"))));
        send.EnsureSuccessStatusCode();
        Assert.Equal(address, mail.Address);
        var verifyHtml = await send.Content.ReadAsStringAsync();
        using var complete = await browser.PostAsync("/account/public/register/complete", Form(
            ("Intent", Field(verifyHtml, "Intent")), ("Challenge", Field(verifyHtml, "Challenge")),
            ("Proof", mail.Proof!), ("Password", "Synthetic!Password7890"),
            ("__RequestVerificationToken", Field(verifyHtml, "__RequestVerificationToken"))));
        Assert.Equal(HttpStatusCode.Redirect, complete.StatusCode);
        using var resumed = await browser.GetAsync(complete.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, resumed.StatusCode);
        var callback = QueryHelpers.ParseQuery(resumed.Headers.Location!.Query);
        Assert.True(callback.ContainsKey("code"));
        Assert.Equal("signup-state", callback["state"].ToString());

        using var tokens = await browser.PostAsync("/connect/token", Form(
            ("client_id", clientId), ("client_secret", SecurityProtocolFixture.Secret),
            ("grant_type", "authorization_code"), ("code", callback["code"].ToString()),
            ("redirect_uri", redirectUri), ("code_verifier", verifier)));
        tokens.EnsureSuccessStatusCode();
        var payload = await tokens.Content.ReadFromJsonAsync<JsonElement>();
        var identity = ReadIdentity(payload);
        Assert.Equal(address, identity.GetProperty("email").GetString());
        Assert.True(identity.GetProperty("email_verified").GetBoolean());
        Assert.True(Guid.TryParseExact(identity.GetProperty(PandaAuthPublicRegistration.ResultClaim).GetString(), "N", out _));

        using var refresh = await browser.PostAsync("/connect/token", Form(
            ("client_id", clientId), ("client_secret", SecurityProtocolFixture.Secret),
            ("grant_type", "refresh_token"), ("refresh_token", payload.GetProperty("refresh_token").GetString()!)));
        refresh.EnsureSuccessStatusCode();
        var refreshedIdentity = ReadIdentity(await refresh.Content.ReadFromJsonAsync<JsonElement>());
        Assert.False(refreshedIdentity.TryGetProperty(PandaAuthPublicRegistration.ResultClaim, out _));

        // A native Drive authorization reuses the public browser session established by registration.
        const string driveSecret = "synthetic-drive-introspection-protocol-secret";
        const string driveReturn = "http://127.0.0.1:47652/drive/callback";
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
            ["Auth:PublicDriveClientRegistration:Enabled"] = "true",
            ["Auth:PublicDriveClientRegistration:Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            ["Auth:PublicDriveClientRegistration:IntrospectionSecret"] = driveSecret,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        Assert.Equal(0, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.DriveArgument], config, environment, TextWriter.Null));
        var driveUrl = QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = "panda-drive-desktop", ["redirect_uri"] = driveReturn, ["response_type"] = "code",
            ["scope"] = "openid drive.team.sync", ["state"] = "drive-state", ["prompt"] = "none",
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
        });
        using var driveAuthorization = await browser.GetAsync(driveUrl);
        Assert.True(driveAuthorization.StatusCode == HttpStatusCode.Redirect, await driveAuthorization.Content.ReadAsStringAsync());
        var driveCallback = QueryHelpers.ParseQuery(driveAuthorization.Headers.Location!.Query);
        Assert.True(driveCallback.TryGetValue("code", out var driveCode), driveAuthorization.Headers.Location.ToString());
        using var driveTokens = await browser.PostAsync("/connect/token", Form(
            ("client_id", "panda-drive-desktop"), ("grant_type", "authorization_code"), ("code", driveCode.ToString()),
            ("redirect_uri", driveReturn), ("code_verifier", verifier)));
        driveTokens.EnsureSuccessStatusCode();
        var driveTokensPayload = await driveTokens.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(identity.GetProperty("sub").GetString(), ReadIdentity(driveTokensPayload).GetProperty("sub").GetString());
        using var introspection = await browser.PostAsync("/connect/introspect", Form(
            ("client_id", "panda-drive-introspection"), ("client_secret", driveSecret),
            ("token", driveTokensPayload.GetProperty("access_token").GetString()!)));
        introspection.EnsureSuccessStatusCode();
        var active = await introspection.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(active.GetProperty("active").GetBoolean());
        Assert.Equal("human", active.GetProperty("subject_type").GetString());
        Assert.Equal(identity.GetProperty("sub").GetString(), active.GetProperty("sub").GetString());
        Assert.Equal(new[] { "panda-drive", "panda-drive-introspection" },
            active.GetProperty("aud").EnumerateArray().Select(audience => audience.GetString()).Order(StringComparer.Ordinal));
    }

    private static JsonElement ReadIdentity(JsonElement response) => JsonSerializer.Deserialize<JsonElement>(
        WebEncoders.Base64UrlDecode(response.GetProperty("id_token").GetString()!.Split('.')[1]));

    internal static string Field(string html, string name)
    {
        var match = Regex.Match(html, "name=\"" + Regex.Escape(name) + "\"[^>]*value=\"([^\"]+)\"");
        Assert.True(match.Success, $"Missing field {name}.");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    internal static FormUrlEncodedContent Form(params (string Name, string Value)[] fields) =>
        new(fields.Select(field => new KeyValuePair<string, string>(field.Name, field.Value)));

    internal sealed class RegistrationMail : IEmailSender
    {
        internal string? Address { get; private set; }
        internal string? Proof { get; private set; }

        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct)
        {
            Address = email;
            Proof = Regex.Match(htmlBody, "<strong>([A-Za-z0-9_-]{32})</strong>").Groups[1].Value;
            return Task.CompletedTask;
        }

        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => Task.CompletedTask;
    }
}
