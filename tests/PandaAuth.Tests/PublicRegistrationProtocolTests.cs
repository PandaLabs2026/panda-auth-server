using System.Net;
using System.Net.Http.Json;
using System.Net.Http.Headers;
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
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationProtocolTests
{
    private static (IConfiguration, IHostEnvironment) DriveRegistration(SecurityProtocolFixture fixture, string driveSecret)
    {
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
        return (config, environment);
    }

    [PostgresTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AccountLogoutInvalidatesOnlyLinkedDriveAccessToken(bool driveFirst)
    {
        const string me = "panda-account-web";
        const string email = "security-admin@example.test";
        const string secret = "synthetic-drive-introspection-protocol-secret";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:EmailLogin:AccountWebEnabled"] = "true",
            ["Auth:EmailLogin:DriveDesktopEnabled"] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        });
        var (config, environment) = DriveRegistration(fixture, secret);
        Assert.Equal(0, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.DriveArgument], config, environment, TextWriter.Null));
        var logout = new Uri("http://localhost/logout");
        await fixture.RegisterClientAsync(me, publicClient: true, logoutUri: logout);
        await fixture.EnableTotpAsync();
        using var browser = fixture.Browser();
        using var other = fixture.Browser();
        using var server = fixture.Browser();

        Task<JsonElement> Drive(HttpClient client, bool silent) =>
            fixture.IssueAsync(client, "panda-drive-desktop", "openid drive.team.sync",
                callbackUri: new Uri("http://127.0.0.1:47652/drive/callback"),
                userName: email, silent: silent, publicClient: true);

        async Task<bool> Active(JsonElement tokens)
        {
            using var response = await server.PostAsync("/connect/introspect", Form(
                ("client_id", "panda-drive-introspection"), ("client_secret", secret),
                ("token", tokens.GetProperty("access_token").GetString()!)));
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("active").GetBoolean();
        }

        var drive = driveFirst ? await Drive(browser, false) : default;
        var account = await fixture.IssueAsync(browser, me, "openid email", userName: email, silent: driveFirst);
        if (!driveFirst) drive = await Drive(browser, true);
        var separate = await Drive(other, false);
        Assert.Equal(fixture.UserId, ReadIdentity(drive).GetProperty("sub").GetString());
        Assert.Equal(fixture.UserId, ReadIdentity(account).GetProperty("sub").GetString());
        Assert.True(await Active(drive));
        Assert.True(await Active(separate));
        using var result = await browser.GetAsync("/connect/logout?client_id=" + me +
            "&post_logout_redirect_uri=" + Uri.EscapeDataString(logout.AbsoluteUri) +
            "&id_token_hint=" + Uri.EscapeDataString(account.GetProperty("id_token").GetString()!));
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.False(await Active(drive));
        Assert.True(await Active(separate));
    }

    [PostgresFact]
    public async Task RegistrationMailBudgetAppliesAcrossDifferentAddresses()
    {
        var mail = new RegistrationMail();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
        }, new Dictionary<string, string> { ["Auth:PublicRegistration:IssuanceBudget"] = "1" });
        async Task Issue(string address)
        {
            await using var scope = fixture.Host.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<PublicRegistrationService>().BeginAsync(Guid.NewGuid(), address, scoped: false, default);
        }
        await Issue("first-registration@example.test");
        Assert.Equal("first-registration@example.test", mail.Address);
        await Issue("second-registration@example.test");
        Assert.Equal("first-registration@example.test", mail.Address);
    }

    [PostgresTheory]
    [InlineData("another+account@example.test", true)]
    [InlineData("public!account@example.test", false)]
    public async Task Email_registration_is_independent_of_the_legacy_username(string address, bool seedCollision)
    {
        const string enabled = "Auth:EmailLogin:PublicEnabled";
        const string password = "Synthetic!Password7890";
        var mail = new RegistrationMail();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        });
        using var scope = fixture.Host.Services.CreateScope();
        var services = scope.ServiceProvider;
        var users = services.GetRequiredService<UserService>();
        var other = new PandaUser { UserName = seedCollision ? address : "registration-test-user" };
        Assert.True((await users.CreateAsync(other, password)).Succeeded);

        var configuration = services.GetRequiredService<IConfiguration>();
        var registration = services.GetRequiredService<PublicRegistrationService>();
        configuration[enabled] = "true";
        var transaction = Guid.NewGuid();
        var challenge = await registration.BeginAsync(transaction, address, scoped: false, default);
        Assert.Equal(address, mail.Address);
        Assert.NotNull(mail.Proof);

        configuration[enabled] = "false";
        Assert.Null(await registration.CompleteAsync(transaction, challenge, mail.Proof, password, scoped: false, default));
        configuration[enabled] = "true";
        var account = Assert.IsType<PandaUser>(await registration.CompleteAsync(transaction, challenge, mail.Proof, password, scoped: false, default));
        Assert.Equal(address, account.Email);
        Assert.Equal(AccountEmailLogin.CompatibilityUserName(account), account.UserName);
        Assert.True(account.EmailConfirmed);
        Assert.NotEqual(other.Id, account.Id);
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NewAccountReceiptAppearsOnlyOnFirstIdentityToken(bool accountCenterRegistration)
    {
        const string publicMe = "fixture-public-me";
        var mail = new RegistrationMail();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string>
        {
            [PublicRegistrationController.EnabledConfiguration] = "true",
            ["Profile:Enabled"] = "true", ["Profile:AllowedClients:0"] = publicMe,
        });

        const string meReturn = "https://auth.pandacloud.cc/public/me/callback/login/pandaauth";
        const string driveSecret = "synthetic-drive-introspection-protocol-secret";
        var clientId = accountCenterRegistration ? publicMe : "registration-protocol-test";
        var redirectUri = accountCenterRegistration ? meReturn : "http://localhost/callback";
        var (config, environment) = DriveRegistration(fixture, driveSecret);
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
                await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { ProfileScopes.Resource } });
            await scopes.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = PandaAuthSessionApi.Scope, Resources = { PandaAuthSessionApi.Audience },
            });
        }
        const string section = "Auth:PublicWebClientRegistration:";
        config[section + "Enabled"] = "true";
        config[section + "AllowAccountCenterRegistration"] = accountCenterRegistration.ToString();
        config[section + "Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database;
        config[section + "Kind"] = "account-center";
        config[section + "ClientId"] = publicMe;
        config[section + "ClientSecret"] = SecurityProtocolFixture.Secret;
        const string sessionSecret = "synthetic-public-me-machine-credentials";
        config[section + "SessionStateClientSecret"] = sessionSecret;
        config[section + "RedirectUri"] = meReturn;
        config[section + "PostLogoutRedirectUri"] = "https://auth.pandacloud.cc/public/me/callback/logout/pandaauth";
        Assert.Equal(0, await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], config, environment, TextWriter.Null));

        const string verifier = "public-registration-test-verifier-012345678901234567890";
        const string address = "new-public-account@example.test";
        if (!accountCenterRegistration)
        {
            await fixture.RegisterClientAsync(clientId);
            using var scope = fixture.Host.Services.CreateScope();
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
        const string allowlist = "Auth:PublicRegistration:ClientAllowlist";
        var runtime = fixture.Host.Services.GetRequiredService<IConfiguration>();
        runtime[allowlist] = clientId + "-other";
        using (var refused = await browser.GetAsync(authorizeUrl))
            Assert.Equal("invalid_request", QueryHelpers.ParseQuery(refused.Headers.Location!.Query)["error"].ToString());
        runtime[allowlist] = clientId;
        using var start = await browser.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        using var entry = await browser.GetAsync(start.Headers.Location);
        entry.EnsureSuccessStatusCode();
        var entryHtml = await entry.Content.ReadAsStringAsync();
        runtime[allowlist] = "";
        using (var closed = await browser.PostAsync("/account/public/register/send", Form(
            ("Intent", Field(entryHtml, "Intent")), ("Email", address),
            ("__RequestVerificationToken", Field(entryHtml, "__RequestVerificationToken")))))
            Assert.Equal(HttpStatusCode.BadRequest, closed.StatusCode);
        Assert.Null(mail.Address);
        runtime[allowlist] = clientId;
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

        // Closing registration must refuse a new signup without invalidating existing accounts.
        fixture.Host.Services.GetRequiredService<IConfiguration>()[PublicRegistrationController.EnabledConfiguration] = "false";
        using var disabled = await browser.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, disabled.StatusCode);
        Assert.Equal("invalid_request", QueryHelpers.ParseQuery(disabled.Headers.Location!.Query)["error"].ToString());

        // A native Drive authorization reuses the public browser session established by registration.
        const string driveReturn = "http://127.0.0.1:47652/drive/callback";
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
        var meUrl = QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = publicMe, ["redirect_uri"] = meReturn, ["response_type"] = "code",
            ["scope"] = $"openid {ProfileScopes.Read} {ProfileScopes.Write}", ["state"] = "me-state", ["prompt"] = "none",
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
        });
        using var meAuthorization = await browser.GetAsync(meUrl);
        Assert.Equal(HttpStatusCode.Redirect, meAuthorization.StatusCode);
        var meCallback = QueryHelpers.ParseQuery(meAuthorization.Headers.Location!.Query);
        Assert.True(meCallback.TryGetValue("code", out var meCode));
        using var meTokens = await browser.PostAsync("/connect/token", Form(
            ("client_id", publicMe), ("client_secret", SecurityProtocolFixture.Secret),
            ("grant_type", "authorization_code"), ("code", meCode.ToString()), ("redirect_uri", meReturn), ("code_verifier", verifier)));
        meTokens.EnsureSuccessStatusCode();
        var mePayload = await meTokens.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(identity.GetProperty("sub").GetString(), ReadIdentity(mePayload).GetProperty("sub").GetString());
        using var update = new HttpRequestMessage(HttpMethod.Patch, PandaAuthProfileApi.Self)
        {
            Content = JsonContent.Create(new { displayName = "Bamboo fixture" }),
        };
        update.Headers.Authorization = new AuthenticationHeaderValue("Bearer", mePayload.GetProperty("access_token").GetString());
        update.Headers.TryAddWithoutValidation("If-Match", "\"0\"");
        using var updated = await browser.SendAsync(update);
        updated.EnsureSuccessStatusCode();
        Assert.Equal("Bamboo fixture", (await updated.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("displayName").GetString());

        using var machine = await browser.PostAsync("/connect/token", Form(
            ("client_id", PandaAuthSessionApi.PublicMeClientId), ("client_secret", sessionSecret),
            ("grant_type", "client_credentials"), ("scope", PandaAuthSessionApi.Scope)));
        machine.EnsureSuccessStatusCode();
        var machineToken = (await machine.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString();
        var publicSid = Guid.NewGuid().ToString("N");
        using var ownRevocation = new HttpRequestMessage(HttpMethod.Post, PandaAuthSessionApi.Revoke)
        {
            Content = JsonContent.Create(new SessionStateRevokeRequest(publicSid)),
        };
        ownRevocation.Headers.Authorization = new AuthenticationHeaderValue("Bearer", machineToken);
        using var revoked = await browser.SendAsync(ownRevocation);
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);
        using var sharedRevocation = new HttpRequestMessage(HttpMethod.Post, PandaAuthSessionApi.SsoRevoke)
        {
            Content = JsonContent.Create(new SessionStateRevokeRequest(publicSid)),
        };
        sharedRevocation.Headers.Authorization = new AuthenticationHeaderValue("Bearer", machineToken);
        using var forbidden = await browser.SendAsync(sharedRevocation);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

        using var passwordPanel = new HttpRequestMessage(HttpMethod.Get, "/account/public/change-password");
        passwordPanel.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var passwordToken = await browser.SendAsync(passwordPanel);
        passwordToken.EnsureSuccessStatusCode();
        Assert.False(string.IsNullOrWhiteSpace((await passwordToken.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()));

        using var freshLogin = await browser.GetAsync(driveUrl.Replace("prompt=none", "prompt=login", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.Redirect, freshLogin.StatusCode);
        Assert.StartsWith("/account/public/login?", new Uri(browser.BaseAddress!, freshLogin.Headers.Location!).PathAndQuery);
        using var loginPage = await browser.GetAsync(freshLogin.Headers.Location);
        loginPage.EnsureSuccessStatusCode();
        Assert.Contains("/account/public/forgot-password?", await loginPage.Content.ReadAsStringAsync(), StringComparison.Ordinal);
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
            Proof = subject == EmailTemplates.PasswordReset(string.Empty).Subject
                ? Regex.Match(htmlBody, "<p[^>]*>([A-Za-z0-9_-]{43})</p>").Groups[1].Value
                : Regex.Match(htmlBody, "<strong>([A-Za-z0-9_-]{32})</strong>").Groups[1].Value;
            return Task.CompletedTask;
        }

        internal List<AccountNotice> AccountNotices { get; } = [];

        public Task SendAccountNoticeAsync(string email, AccountNotice notice, Guid deliveryId, CancellationToken ct)
        {
            AccountNotices.Add(notice);
            return Task.CompletedTask;
        }

        internal int Notices { get; private set; }
        internal string? Previous { get; private set; }

        internal string? CurrentProof { get; private set; }
        internal string? CurrentAddress { get; private set; }
        public Task SendCurrentEmailProofAsync(string email, string token, CancellationToken ct)
        {
            CurrentAddress = email;
            CurrentProof = token;
            return Task.CompletedTask;
        }

        public Task SendEmailChangeConfirmationAsync(string email, string token, CancellationToken ct)
        {
            Address = email;
            Proof = token;
            return Task.CompletedTask;
        }

        public Task SendEmailChangeNoticeAsync(string email, CancellationToken ct)
        {
            Previous = email;
            Notices++;
            return Task.CompletedTask;
        }

        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => Task.CompletedTask;
    }
}
