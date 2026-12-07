using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PandaAuth.Server.Infrastructure.Messaging;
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
        var mailbox = new Mailbox();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:Issuer"] = auth.AbsoluteUri, ["Auth:PublicRegistrationPilot"] = "true" },
            factory => factory.UseKestrel(server => server.Listen(IPAddress.Loopback, authPort)));
        await fixture.RegisterClientAsync("knowledge-personal-pilot", callbackUri: new Uri(knowledge, "callback/pandaauth"));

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
        await File.WriteAllTextAsync(Path.Combine(frontend.FullName, "index.html"), "<!doctype html><title>Knowledge personal protocol fixture</title>");

        var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(knowledgeDll);
        var settings = new Dictionary<string, string> {
            ["ASPNETCORE_ENVIRONMENT"] = "Development",
            ["PilotMode"] = "personal", ["PilotPort"] = knowledgePort.ToString(),
            ["Knowledge__PublicIssuer"] = auth.AbsoluteUri, ["Knowledge__ClientId"] = "knowledge-personal-pilot",
            ["Knowledge__ClientSecret"] = SecurityProtocolFixture.Secret, ["Knowledge__PersonalSpaceRoot"] = spaces.FullName,
            ["Knowledge__Frontend"] = frontend.FullName, ["Knowledge__KeyPath"] = keys.FullName,
            ["Kestrel__Certificates__Default__Path"] = certPath,
            ["Kestrel__Certificates__Default__Password"] = certPassword,
        };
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
            var a = await RegisterAndSave(alice, "alice@example.test", "Alice isolated draft");
            var b = await RegisterAndSave(bob, "bob@example.test", "Bob isolated draft");
            Assert.NotEqual(a.Id, b.Id);
            Assert.Equal(2, spaces.EnumerateFiles("*.db").Count());
            await VerifyForeignDenied(alice, b.Id);
            await VerifyForeignDenied(bob, a.Id);
            using var logout = await Write(alice, HttpMethod.Post, "account/logout", new { });
            Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await alice.GetAsync(new Uri(knowledge, "api/pilot/session"))).StatusCode);
            using var fresh = Browser();
            await Login(fresh, "alice@example.test", a.Password);
            await VerifyDraft(fresh, a.Id, "Alice isolated draft");
            Assert.Equal(2, spaces.EnumerateFiles("*.db").Count());
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            await Task.WhenAll(output, errors);
            root.Delete(recursive: true);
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
