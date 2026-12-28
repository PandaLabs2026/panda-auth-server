extern alias CloudConsole;

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;
using Cloud = CloudConsole::PandaCloud.Console.Program;

namespace PandaAuth.Tests;

public sealed partial class OrganizationProtocolJointTests
{
    // The Console checks that its configured directory exists. The hosted key manager can
    // start even with an ephemeral protector, so give it a per-test in-memory repository too.
    private sealed class FixtureRepository : Microsoft.AspNetCore.DataProtection.Repositories.IXmlRepository
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<System.Xml.Linq.XElement> elements = new();
        public IReadOnlyCollection<System.Xml.Linq.XElement> GetAllElements() =>
            elements.Select(e => new System.Xml.Linq.XElement(e)).ToArray();
        public void StoreElement(System.Xml.Linq.XElement element, string friendlyName) =>
            elements.Enqueue(new System.Xml.Linq.XElement(element));
    }

    private sealed class EmptyKeyDirectory : IDisposable
    {
        private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("org-console-keys-");
        public string FullName => root.FullName;
        public void Dispose() => root.Delete();
    }

    private sealed class DirectoryTransport(string subject, string key) : HttpMessageHandler
    {
        internal int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("http://127.0.0.1:5101/v1/registry/platform/organizations?limit=25", request.RequestUri!.AbsoluteUri);
            Assert.True(request.Headers.Authorization?.Parameter == key);
            Assert.False(request.Headers.Contains("Cookie"));
            Assert.Equal(subject, Assert.Single(request.Headers.GetValues("X-Account-Operator")));
            Assert.Equal("https://auth.pandacloud.cc/", Assert.Single(request.Headers.GetValues("X-Account-Issuer")));
            Calls++;
            return Task.FromResult(new HttpResponseMessage { Content = JsonContent.Create(new { items = Array.Empty<object>() }) });
        }
    }

    private static async Task WithConsole(TestServer issuer, string credential, HttpClient browser, SignIn signIn,
        string subject, Func<Task> withdraw)
    {
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var registry = new DirectoryTransport(subject, key);
        using var keys = new EmptyKeyDirectory();
        var origin = new Uri("https://console.pandacloud.cc/");
        var health = new Availability();
        await using var factory = new WebApplicationFactory<Cloud>().WithWebHostBuilder(builder =>
        {
            const string section = "PandaCloud:Console:";
            builder.UseEnvironment("Development");
            builder.UseTestServer();
            builder.UseSetting(section + "Identity:Issuer", "https://auth.pandacloud.cc");
            builder.UseSetting(section + "Identity:ClientId", FirstPartyClients.CloudConsoleWeb);
            builder.UseSetting(section + "Identity:ClientSecret", credential);
            builder.UseSetting(section + "Identity:AccountSsoEnabled", "true");
            builder.UseSetting(section + "PublicOrigin", origin.GetLeftPart(UriPartial.Authority));
            builder.UseSetting(section + "KeyRingPath", keys.FullName);
            builder.UseSetting(section + "OrganizationDirectory:Port", "5101");
            builder.UseSetting(section + "OrganizationDirectory:Token", key);
            builder.UseSetting(section + "OrganizationDirectory:IssuerProof", "true");
            builder.ConfigureLogging(log => log.ClearProviders());
            builder.ConfigureServices(services =>
            {
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                services.PostConfigure<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>(
                    options => options.XmlRepository = new FixtureRepository());
                services.Configure<OpenIdConnectOptions>("PandaAuth", options =>
                    options.BackchannelHttpHandler = new Backchannel(issuer, health));
                services.AddHttpClient("AccountSession").ConfigurePrimaryHttpMessageHandler(() => new Backchannel(issuer, health));
                services.AddHttpClient("OrganizationDirectory").ConfigurePrimaryHttpMessageHandler(() => registry);
            });
        });
        using var console = factory.CreateClient(new WebApplicationFactoryClientOptions
            { BaseAddress = origin, AllowAutoRedirect = false });
        using var challenge = await console.GetAsync("/login");
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var url = challenge.Headers.Location!;
        Assert.True(url.GetLeftPart(UriPartial.Path) == new Uri(Account, PandaAuthEndpoints.Authorization).AbsoluteUri);
        var query = QueryHelpers.ParseQuery(url.Query);
        Assert.Equal(ConsoleCallback, query["redirect_uri"].ToString());
        Assert.Equal("S256", query["code_challenge_method"].ToString());
        using var start = await browser.GetAsync(url.PathAndQuery);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var target = await signIn.Complete(browser, start.Headers.Location!);
        Assert.True(target.GetLeftPart(UriPartial.Path) == ConsoleCallback);
        using var callback = await console.GetAsync(target);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        using var session = await console.GetAsync("/api/session");
        Assert.Equal(HttpStatusCode.OK, session.StatusCode);
        var data = (await session.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data");
        Assert.Equal(subject, data.GetProperty("subject").GetString());
        var capabilities = data.GetProperty("capabilities").EnumerateArray().Select(x => x.GetString()).ToArray();
        Assert.Contains("organizations.read", capabilities);
        Assert.DoesNotContain("organizations.register", capabilities);
        const string path = "/api/organizations";
        using var allowed = await console.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        await withdraw();
        using var denied = await console.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(1, registry.Calls);
    }
}
