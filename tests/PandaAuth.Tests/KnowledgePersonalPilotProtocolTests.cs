using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.AspNetCore.WebUtilities;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;
using Xunit.Abstractions;

namespace PandaAuth.Tests;

[Collection("Knowledge personal loopback")]
public sealed class KnowledgePersonalPilotProtocolTests(ITestOutputHelper receipt)
{
    [KnowledgePersonalPilotFact]
    public async Task Two_registered_accounts_save_and_reopen_isolated_first_documents()
    {
        var knowledgeDll = Environment.GetEnvironmentVariable("PANDA_KNOWLEDGE_PILOT_DLL")
            ?? throw new InvalidOperationException("Set PANDA_KNOWLEDGE_PILOT_DLL to the isolated Knowledge build.");
        var authPort = FreePort();
        var knowledgePort = FreePort();
        var auth = new Uri($"http://127.0.0.1:{authPort}/");
        var knowledge = new Uri($"https://localhost:{knowledgePort}/");
        var mailPort = Environment.GetEnvironmentVariable("PANDA_PILOT_SMTP_PORT");
        var mailbox = new Mailbox(mailPort is null ? null : int.Parse(mailPort));
        var registryConnection = Environment.GetEnvironmentVariable("PANDA_PILOT_PG_REGISTRY");
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:Issuer"] = auth.AbsoluteUri, ["Auth:PublicRegistrationPilot"] = "true",
                ["Auth:PublicRegistrationPilotClientId"] = "knowledge-personal-pilot" },
            factory => factory.UseKestrel(server => server.Listen(IPAddress.Loopback, authPort)));
        await fixture.RegisterClientAsync("knowledge-personal-pilot", callbackUri: new Uri(knowledge, "callback/pandaauth"));
        var platformPilot = Environment.GetEnvironmentVariable("PANDA_PILOT_PLATFORM_ADMISSION") == "1";
        const string historicalEmail = "historical@example.test";
        var historicalPassword = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var historicalUser = new PandaUser
        {
            UserName = historicalEmail, Email = historicalEmail, EmailConfirmed = true, RegisterChannel = RegisterChannel.Email,
        };
        if (platformPilot)
        {
            using var scope = fixture.Host.Services.CreateScope();
            await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider);
            await CloudControlRegistration.ApplyOnlyAsync(scope.ServiceProvider, new AuthOptions {
                Issuer = PandaMadeScopes.CloudIssuer, CloudControl = new() { Enabled = true },
            });
            await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
            // Keep the fixture administrator's existing subject, roles and credentials.
            // Historical accounts using Email must still be admitted to their existing clients.
            await using (var db = fixture.Context())
            {
                db.Users.Single(user => user.Id == fixture.UserId).RegisterChannel = RegisterChannel.Email;
                await db.SaveChangesAsync();
            }
            await fixture.EnableTotpAsync();
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(historicalUser, historicalPassword)).Succeeded);
        }

        var root = Directory.CreateTempSubdirectory("knowledge-personal-");
        using var rsa = RSA.Create(2048);
        var certificateRequest = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        certificateRequest.CertificateExtensions.Add(san.Build());
        using var certificate = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var certPath = Path.Combine(root.FullName, "knowledge.pfx");
        var certPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await File.WriteAllBytesAsync(certPath, certificate.Export(X509ContentType.Pfx, certPassword));
        var spaces = root.CreateSubdirectory("spaces");
        var keys = root.CreateSubdirectory("keys");
        var frontend = root.CreateSubdirectory("frontend");
        var frontendPath = Environment.GetEnvironmentVariable("PANDA_PILOT_FRONTEND");
        if (frontendPath is null)
            await File.WriteAllTextAsync(Path.Combine(frontend.FullName, "index.html"), "<!doctype html><title>Knowledge personal protocol fixture</title>");

        var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true };
        RemoveFixtureCredentials(start);
        start.ArgumentList.Add(knowledgeDll);
        var settings = new Dictionary<string, string> {
            ["ASPNETCORE_ENVIRONMENT"] = "Development",
            ["PilotMode"] = "personal", ["PilotPort"] = knowledgePort.ToString(),
            ["Knowledge__PublicIssuer"] = auth.AbsoluteUri, ["Knowledge__ClientId"] = "knowledge-personal-pilot",
            ["Knowledge__ClientSecret"] = SecurityProtocolFixture.Secret, ["Knowledge__PersonalSpaceRoot"] = spaces.FullName,
            ["Knowledge__Frontend"] = frontendPath ?? frontend.FullName, ["Knowledge__KeyPath"] = keys.FullName,
            ["Kestrel__Certificates__Default__Path"] = certPath,
            ["Kestrel__Certificates__Default__Password"] = certPassword,
        };
        if (registryConnection is not null)
        {
            settings["PilotStorage"] = "postgres";
            settings["Knowledge__PersonalPostgres__Registry"] = registryConnection;
            settings["Knowledge__PersonalPostgres__Slot1"] = Required("PANDA_PILOT_PG_SLOT1");
            settings["Knowledge__PersonalPostgres__Slot2"] = Required("PANDA_PILOT_PG_SLOT2");
        }
        foreach (var pair in settings) start.Environment[pair.Key] = pair.Value;
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Knowledge.");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        try
        {
            using var alice = Browser();
            using var bob = Browser();
            for (var attempt = 0; attempt < 80; attempt++)
            {
                if (process.HasExited)
                    throw new InvalidOperationException($"Knowledge exited with {process.ExitCode}: {await errors}");
                try { using var response = await alice.GetAsync(knowledge); if (response.IsSuccessStatusCode) break; }
                catch (HttpRequestException) when (attempt < 79) { }
                await Task.Delay(250);
            }
            Assert.Equal(HttpStatusCode.Unauthorized, (await alice.GetAsync(new Uri(knowledge, "api/pilot/session"))).StatusCode);
            var browserScript = Environment.GetEnvironmentVariable("PANDA_PILOT_BROWSER_SCRIPT");
            if (browserScript is not null)
            {
                var browserRunner = new ProcessStartInfo("node");
                RemoveFixtureCredentials(browserRunner);
                browserRunner.ArgumentList.Add(browserScript);
                browserRunner.ArgumentList.Add(knowledge.AbsoluteUri);
                if (platformPilot) browserRunner.ArgumentList.Add(auth.AbsoluteUri);
                using var browserProcess = Process.Start(browserRunner) ?? throw new InvalidOperationException("Could not start browser tests.");
                try
                {
                    using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                    await browserProcess.WaitForExitAsync(deadline.Token);
                    Assert.Equal(0, browserProcess.ExitCode);
                }
                finally { if (!browserProcess.HasExited) browserProcess.Kill(entireProcessTree: true); }
                Assert.Equal(2, await SpaceCount());
                await VerifyRegistrationSources();
                if (platformPilot)
                {
                    await VerifyHistoricalEmailLogin();
                    await VerifyPlatformAdministrator();
                }
                return;
            }
            var a = await RegisterAndSave(alice, "alice@example.test", "Alice isolated draft");
            var b = await RegisterAndSave(bob, "bob@example.test", "Bob isolated draft");
            Assert.NotEqual(a.Id, b.Id);
            await VerifyRegistrationSources();
            Assert.Equal(2, await SpaceCount());
            await VerifyForeignDenied(alice, b.Id);
            await VerifyForeignDenied(bob, a.Id);
            using var logout = await Write(alice, HttpMethod.Post, "account/logout", new { });
            Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await alice.GetAsync(new Uri(knowledge, "api/pilot/session"))).StatusCode);
            using var fresh = Browser();
            await Login(fresh, "alice@example.test", a.Password);
            await VerifyDraft(fresh, a.Id, "Alice isolated draft");
            Assert.Equal(2, await SpaceCount());
        }

        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            await Task.WhenAll(output, errors);
            root.Delete(recursive: true);
        }

        async Task<int> SpaceCount()
        {
            if (registryConnection is null) return spaces.EnumerateFiles("*.db").Count();
            await using var registry = new Npgsql.NpgsqlConnection(registryConnection);
            await registry.OpenAsync();
            await using var command = new Npgsql.NpgsqlCommand(
                "SELECT count(*) FROM personal_registry.spaces WHERE account_key IS NOT NULL", registry);
            return Convert.ToInt32(await command.ExecuteScalarAsync());
        }

        async Task VerifyRegistrationSources()
        {
            await using var db = fixture.Context();
            var registered = db.Users.Where(user => user.Email == "alice@example.test" || user.Email == "bob@example.test").ToArray();
            Assert.Equal(2, registered.Length);
            Assert.All(registered, user =>
            {
                Assert.True(user.IsPublicSelfRegistered);
                Assert.Equal(RegisterChannel.Email, user.RegisterChannel);
                Assert.True(user.EmailConfirmed);
            });
            if (platformPilot)
            {
                foreach (var id in new[] { historicalUser.Id, fixture.UserId })
                {
                    var historical = db.Users.Single(user => user.Id == id);
                    Assert.Equal(RegisterChannel.Email, historical.RegisterChannel);
                    Assert.False(historical.IsPublicSelfRegistered);
                }
            }
            receipt.WriteLine("PASS: persisted source distinguishes the two public registrations from historical Email accounts");
        }

        async Task VerifyHistoricalEmailLogin()
        {
            using var browser = Browser();
            var callback = new Uri("https://fixture.invalid/" + FirstPartyClients.MeWeb + "/callback");
            const string verifier = "historical-email-oidc-code-verifier-fixture-0123456789";
            var challenge = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
            var authorize = new Uri(auth, QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
            {
                ["client_id"] = FirstPartyClients.MeWeb, ["redirect_uri"] = callback.AbsoluteUri,
                ["response_type"] = "code", ["scope"] = "openid profile",
                ["code_challenge_method"] = "S256", ["code_challenge"] = challenge,
            }));
            using var initial = await browser.GetAsync(authorize);
            var login = Redirect(authorize, initial);
            Assert.Equal("/account/login", login.AbsolutePath);
            using var posted = await Form(browser, login, ("UserName", historicalEmail), ("Password", historicalPassword),
                ("ReturnUrl", Query(login, "returnUrl")));
            using var authorized = await browser.GetAsync(Redirect(login, posted));
            var returned = Redirect(authorize, authorized);
            Assert.Equal(callback.GetLeftPart(UriPartial.Path), returned.GetLeftPart(UriPartial.Path));
            var code = Query(returned, "code");
            Assert.False(string.IsNullOrEmpty(code), "Historical Email user must retain existing client authorization.");
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = FirstPartyClients.MeWeb, ["client_secret"] = "existing-fixture-secret",
                ["grant_type"] = "authorization_code", ["code"] = code,
                ["redirect_uri"] = callback.AbsoluteUri, ["code_verifier"] = verifier,
            });
            using var exchanged = await browser.PostAsync(new Uri(auth, "connect/token"), form);
            Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
            using var tokens = JsonDocument.Parse(await exchanged.Content.ReadAsStringAsync());
            var idToken = new JsonWebToken(tokens.RootElement.GetProperty("id_token").GetString()!);
            Assert.Equal(auth.AbsoluteUri, idToken.Issuer);
            Assert.Equal(historicalUser.Id, idToken.Subject);
            receipt.WriteLine("PASS: historical Email account retained authorization and token exchange for the existing Me Web client");
        }

        async Task VerifyPlatformAdministrator()
        {
            using var admin = new HttpClient(new HttpClientHandler {
                CookieContainer = new CookieContainer(), UseProxy = false, AllowAutoRedirect = false,
            }) { BaseAddress = auth, Timeout = TimeSpan.FromSeconds(25) };
            var adminTokens = await fixture.IssueAsync(admin, PandaAuthAdminApi.ClientId,
                "openid roles offline_access " + PandaAuthAdminApi.Scope);
            var adminAccess = adminTokens.GetProperty("access_token").GetString()!;
            Assert.Equal(HttpStatusCode.OK, await SecurityProtocolFixture.ReadAdminAsync(admin, adminAccess));
            using (var create = new HttpRequestMessage(HttpMethod.Post, PandaAuthAdminApi.Users) {
                Content = JsonContent.Create(new AdminCreateUserRequest("platform-receipt-user", "platform-receipt@example.test",
                    null, "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20)), false)),
            })
            {
                create.Headers.Authorization = new("Bearer", adminAccess);
                using var response = await admin.SendAsync(create);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            }
            await using (var context = fixture.Context())
                Assert.True(context.Users.Any(user => user.Email == "platform-receipt@example.test"));
            receipt.WriteLine("PASS: historical Email administrator signed in with TOTP and read and created a synthetic user");

            const string verifier = "cloud-control-pkce-verifier-012345678901234567890123456789";
            foreach (var (client, scope) in new[] {
                (FirstPartyClients.CloudConsoleWeb, CloudControlScopes.ResourcesRead),
                (FirstPartyClients.CloudOperationWeb, CloudControlScopes.SummaryRead),
                (FirstPartyClients.FleetAdminWeb, "fleet.read"),
            })
            {
                using var authorization = await admin.GetAsync(CloudControlProtocolTests.Fixture.AuthorizationRequest(client, [scope]));
                Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
                var location = authorization.Headers.Location!;
                Assert.Equal(CloudControlProtocolTests.Callback(client).AbsolutePath, location.AbsolutePath);
                var code = QueryHelpers.ParseQuery(location.Query)["code"].ToString();
                Assert.False(string.IsNullOrEmpty(code), $"Administrator must receive an authorization code for {client}.");
                using var exchanged = await admin.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string,string> {
                    ["client_id"] = client, ["client_secret"] = "existing-fixture-secret", ["grant_type"] = "authorization_code",
                    ["code"] = code, ["redirect_uri"] = CloudControlProtocolTests.Callback(client).AbsoluteUri,
                    ["code_verifier"] = verifier,
                }));
                Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
                using var tokens = JsonDocument.Parse(await exchanged.Content.ReadAsStringAsync());
                using var introspected = await admin.PostAsync("/connect/introspect", new FormUrlEncodedContent(new Dictionary<string,string> {
                    ["client_id"] = FirstPartyClients.FleetApi, ["client_secret"] = "api-fixture-secret",
                    ["token"] = tokens.RootElement.GetProperty("access_token").GetString()!,
                }));
                Assert.Equal(HttpStatusCode.OK, introspected.StatusCode);
                using var result = JsonDocument.Parse(await introspected.Content.ReadAsStringAsync());
                var principal = result.RootElement;
                Assert.True(principal.GetProperty("active").GetBoolean());
                Assert.Equal(fixture.UserId, principal.GetProperty("sub").GetString());
                Assert.Equal(auth.AbsoluteUri, principal.GetProperty("iss").GetString());
                Assert.Equal(client, principal.GetProperty("client_id").GetString());
                Assert.Contains(scope, principal.GetProperty("scope").GetString()!.Split(' '));
                receipt.WriteLine($"PASS: administrator preserved registered PKCE and resource scope for {client}");
            }
        }

        HttpClient Browser() => new(new HttpClientHandler {
            AllowAutoRedirect = false, UseProxy = false, CookieContainer = new CookieContainer(),
            ServerCertificateCustomValidationCallback = (request, received, _, _) =>
                request.RequestUri?.Host == knowledge.Host && request.RequestUri.Port == knowledge.Port &&
                received?.Thumbprint == certificate.Thumbprint,
        }) { Timeout = TimeSpan.FromSeconds(25) };

        async Task<(string Id, string Password)> RegisterAndSave(HttpClient browser, string email, string marker)
        {
            var elapsed = Stopwatch.StartNew();
            var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
            await Login(browser, email, password, register: true);
            using var tree = await browser.GetAsync(new Uri(knowledge, "api/pilot/tree"));
            Assert.Equal(HttpStatusCode.OK, tree.StatusCode);
            using var treeJson = JsonDocument.Parse(await tree.Content.ReadAsStringAsync());
            var folder = treeJson.RootElement.EnumerateArray().First(node =>
                node.GetProperty("kind").GetString() == "folder" && node.GetProperty("canCreate").GetBoolean());
            using var created = await Write(browser, HttpMethod.Post, "api/pilot/documents",
                new { parentId = folder.GetProperty("id").GetString(), title = marker, markdown = "" });
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);
            using var json = JsonDocument.Parse(await created.Content.ReadAsStringAsync());
            var id = json.RootElement.GetProperty("id").GetString()!;
            using var saved = await Write(browser, HttpMethod.Put, $"api/pilot/documents/{id}/draft/body",
                new { expectedRevision = 0, text = marker });
            Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
            await VerifyDraft(browser, id, marker);
            receipt.WriteLine($"Registration through persisted draft: {elapsed.ElapsedMilliseconds} ms");
            return (id, password);
        }

        async Task Login(HttpClient browser, string email, string password, bool register = false)
        {
            var uri = new Uri(knowledge, "account/login?returnUrl=%2Fdocuments");
            for (var step = 0; step < 10; step++)
            {
                receipt.WriteLine($"OIDC step {step}: {(uri.Port == auth.Port ? "Auth" : "Knowledge")} {uri.AbsolutePath}");
                if (uri.AbsolutePath == "/account/login" && uri.Port == auth.Port)
                {
                    if (register)
                    {
                        using var loginPage = await browser.GetAsync(uri);
                        Assert.Equal(HttpStatusCode.OK, loginPage.StatusCode);
                        var link = Regex.Match(await loginPage.Content.ReadAsStringAsync(),
                            "href=\"(/account/register[^\"]*)\"");
                        Assert.True(link.Success);
                        var registration = new Uri(auth, WebUtility.HtmlDecode(link.Groups[1].Value));
                        var returnUrl = Query(registration, "returnUrl");
                        Assert.StartsWith("/connect/authorize", returnUrl);
                        using var started = await Form(browser, registration, ("Email", email), ("ReturnUrl", returnUrl));
                        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
                        using var confirmed = await Form(browser, new Uri(auth, "account/register/confirm"),
                            ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password), ("ReturnUrl", returnUrl));
                        uri = Redirect(uri, confirmed);
                        register = false;
                        continue;
                    }
                    using var posted = await Form(browser, uri, ("UserName", email), ("Password", password),
                        ("ReturnUrl", Query(uri, "returnUrl")));
                    Assert.Equal(HttpStatusCode.Redirect, posted.StatusCode);
                    uri = Redirect(uri, posted);
                    continue;
                }
                using var response = await browser.GetAsync(uri);
                if (uri.Port == knowledge.Port && uri.AbsolutePath == "/documents")
                {
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                    using var session = await browser.GetAsync(new Uri(knowledge, "api/pilot/session"));
                    Assert.Equal(HttpStatusCode.OK, session.StatusCode);
                    return;
                }
                uri = Redirect(uri, response);
            }
            Assert.Fail("Knowledge OIDC callback did not establish a session.");
        }

        async Task VerifyDraft(HttpClient browser, string id, string marker)
        {
            using var response = await browser.GetAsync(new Uri(knowledge, $"api/pilot/documents/{id}"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains(marker, await response.Content.ReadAsStringAsync());
        }

        async Task VerifyForeignDenied(HttpClient browser, string id)
        {
            using var read = await browser.GetAsync(new Uri(knowledge, $"api/pilot/documents/{id}"));
            Assert.Equal(HttpStatusCode.NotFound, read.StatusCode);
            using var write = await Write(browser, HttpMethod.Put, $"api/pilot/documents/{id}/draft/body",
                new { expectedRevision = 1, text = "foreign write" });
            Assert.Equal(HttpStatusCode.NotFound, write.StatusCode);
        }

        async Task<HttpResponseMessage> Write(HttpClient browser, HttpMethod method, string path, object body)
        {
            using var request = new HttpRequestMessage(method, new Uri(knowledge, path)) { Content = JsonContent.Create(body) };
            request.Headers.Add("X-Knowledge-Pilot", "1");
            return await browser.SendAsync(request);
        }
    }

    private static string Query(Uri uri, string key) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(uri.Query)[key].ToString();

    private static Uri Redirect(Uri current, HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.NotNull(response.Headers.Location);
        return new Uri(current, response.Headers.Location);
    }

    private static async Task<HttpResponseMessage> Form(HttpClient browser, Uri uri, params (string Key, string Value)[] fields)
    {
        using var page = await browser.GetAsync(uri);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var hidden = Regex.Match(await page.Content.ReadAsStringAsync(),
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(hidden.Success);
        using var form = new FormUrlEncodedContent(fields.Append(("__RequestVerificationToken", hidden.Groups[1].Value))
            .Select(field => new KeyValuePair<string, string>(field.Item1, field.Item2)));
        return await browser.PostAsync(uri, form);
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing {name}.");

    private static void RemoveFixtureCredentials(ProcessStartInfo process)
    {
        foreach (var name in process.Environment.Keys.Where(name =>
                     name is "PANDA_AUTH_TEST_POSTGRES" or "POSTGRES_PASSWORD" or "ConnectionStrings__KnowledgeMigration" ||
                     name.StartsWith("PANDA_PILOT_PG_", StringComparison.Ordinal)).ToArray())
            process.Environment.Remove(name);
    }

    private sealed class Mailbox(int? port) : IEmailSender
    {
        internal ConcurrentDictionary<string, string> Tokens { get; } = new();
        public async Task SendEmailConfirmationAsync(string email, string token, CancellationToken ct)
        {
            if (port is not null)
            {
                using var client = new SmtpClient("127.0.0.1", port.Value);
                var template = EmailTemplates.EmailConfirmation(token);
                using var message = new MailMessage("panda-account@example.test", email, template.Subject, template.Html) { IsBodyHtml = true };
                await client.SendMailAsync(message, ct);
            }
            Tokens[email] = token;
        }
        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct) => throw new NotSupportedException();
        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => throw new NotSupportedException();
    }
}

public sealed class KnowledgePersonalPilotFactAttribute : FactAttribute
{
    public KnowledgePersonalPilotFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")) ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_KNOWLEDGE_PILOT_DLL")))
            Skip = "Requires task-owned PostgreSQL and a locally built Knowledge pilot.";
    }
}

[CollectionDefinition("Knowledge personal loopback", DisableParallelization = true)]
public sealed class KnowledgePersonalLoopbackCollection;
