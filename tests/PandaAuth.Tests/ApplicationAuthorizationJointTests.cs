extern alias ApplicationAdmin;
extern alias DemoApplication;

using System.Net;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class ApplicationAuthorizationJointTests
{
    private static readonly Uri Authority = new("https://auth.example.test/");

    private sealed record Application(string Key, string Name)
    {
        public Uri Origin => new($"https://{Key}.example.test/");
        public Uri Admin => new(Origin, "admin/");
        public string ClientId => Key + "-web";
        public string Audience => Key + "-api";
        public string Scope => Key + ".operate";
        public Uri Access => new(Authority, "/app-access/?applicationKey=" + Key);
    }

    [PostgresFact]
    public async Task TwoAppAdminsUsePandaAuth_AndRevocationStopsTheOriginalBrowserSession()
    {
        var reports = new Application("reports", "Reports");
        var assets = new Application("assets", "Assets");
        await using var server = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Authority.AbsoluteUri,
        });
        await server.EnableTotpAsync(administrator: false);
        await ProvisionAsync(server, reports, assets);

        using var transport = new LocalRouting(server.Host.Server.CreateHandler());
        using var admin = new WebApplicationFactory<ApplicationAdmin::Program>().WithWebHostBuilder(builder =>
        {
            Configure(builder, transport, Path.GetFullPath(Path.Combine(TestDirectory(), "../../../panda-auth-admin/src/PandaAuth.Admin")));
            builder.UseSetting("Auth:ApplicationAccess:Enabled", "true");
            builder.UseSetting("Auth:ApplicationAccess:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("Auth:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("Auth:IdpInternalBaseAddress", Authority.AbsoluteUri);
        });
        using var reportsHost = Sample(reports, transport);
        using var assetsHost = Sample(assets, transport);
        transport.Register(Authority.Host, admin.Server.CreateHandler());
        transport.Register(reports.Origin.Host, reportsHost.Server.CreateHandler());
        transport.Register(assets.Origin.Host, assetsHost.Server.CreateHandler());
        using var browser = new HttpClient(new BrowserCookies(transport)) { BaseAddress = Authority };

        using var login = await FollowAsync(browser, await browser.GetAsync(reports.Admin));
        var loginPage = await login.Content.ReadAsStringAsync();
        Assert.Equal("/account/login", login.RequestMessage!.RequestUri!.AbsolutePath);
        using var credentials = await PostAsync(browser, new Uri(Authority, "account/login"), loginPage,
            ("UserName", "security-admin"), ("Password", server.AdminPassword), ("ReturnUrl", Input(loginPage, "ReturnUrl")));
        using var challenge = await FollowAsync(browser, credentials);
        var totpPage = await challenge.Content.ReadAsStringAsync();
        Assert.Equal("/account/mfa/challenge", challenge.RequestMessage!.RequestUri!.AbsolutePath);
        using var signedIn = await FollowAsync(browser, await PostAsync(browser, new Uri(Authority, "account/mfa/challenge/totp"), totpPage,
            ("Code", server.CurrentTotpCode()), ("ReturnUrl", Input(totpPage, "ReturnUrl"))));
        Assert.Equal(reports.Admin, signedIn.RequestMessage!.RequestUri);
        var reportsAdmin = await signedIn.Content.ReadAsStringAsync();
        var reportsAccessUri = AccessLink(reportsAdmin);
        Assert.Equal(reports.Access, reportsAccessUri);

        using var assetsPage = await FollowAsync(browser, await browser.GetAsync(assets.Admin));
        Assert.Equal(assets.Admin, assetsPage.RequestMessage!.RequestUri);
        var assetsAdmin = await assetsPage.Content.ReadAsStringAsync();
        var assetsAccessUri = AccessLink(assetsAdmin);
        Assert.Equal(assets.Access, assetsAccessUri);
        Assert.DoesNotContain(reports.Access.AbsoluteUri, assetsAdmin);

        async Task<HttpStatusCode> OperateAsync(Application application, string page)
        {
            using var response = await PostAsync(browser, new Uri(application.Origin, "admin/operation"), page);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await OperateAsync(reports, reportsAdmin));
        Assert.Equal(HttpStatusCode.OK, await OperateAsync(assets, assetsAdmin));

        using var accessLanding = await browser.GetAsync(reportsAccessUri);
        Assert.Contains("/app-access/login?applicationKey=reports", await accessLanding.Content.ReadAsStringAsync());
        using var reportsAccess = await FollowAsync(browser, await browser.GetAsync("/app-access/login?applicationKey=reports"));
        Assert.Equal(reports.Access, reportsAccess.RequestMessage!.RequestUri);
        var reportsAccessPage = await reportsAccess.Content.ReadAsStringAsync();
        Assert.Contains(reports.Admin.AbsoluteUri, reportsAccessPage);

        using var assetsAccess = await browser.GetAsync(assetsAccessUri);
        var assetsAccessPage = await assetsAccess.Content.ReadAsStringAsync();
        Assert.Contains(assets.Admin.AbsoluteUri, assetsAccessPage);
        Assert.DoesNotContain(reports.Admin.AbsoluteUri, assetsAccessPage);

        using var account = await PostAsync(browser, new Uri(Authority, "/app-access/account?applicationKey=reports"),
            reportsAccessPage, ("account", "security-admin"));
        var accountPage = await account.Content.ReadAsStringAsync();
        Assert.Contains("撤销角色", accountPage);

        // Isolate this authorization assertion from the login OTP replay window.
        await using (var db = server.Context())
        {
            var factor = await db.TotpFactors.SingleAsync(row => row.UserId == server.UserId);
            factor.LastAcceptedTimeStep = null;
            await db.SaveChangesAsync();
        }
        using var revoked = await PostAsync(browser, new Uri(Authority, "/app-access/grant?applicationKey=reports"), accountPage,
            ("subject", server.UserId), ("roleKey", "admin"), ("granted", "false"),
            ("totpCode", server.CurrentTotpCode()), ("currentPassword", server.AdminPassword));
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Contains("角色已撤销", WebUtility.HtmlDecode(await revoked.Content.ReadAsStringAsync()));

        Assert.Equal(HttpStatusCode.Forbidden, await OperateAsync(reports, reportsAdmin));
        Assert.Equal(HttpStatusCode.OK, await OperateAsync(assets, assetsAdmin));
        transport.IntrospectionUnavailable = true;
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await OperateAsync(assets, assetsAdmin));
    }

    private static async Task ProvisionAsync(SecurityProtocolFixture server, params Application[] applications)
    {
        using var services = server.Host.Services.CreateScope();
        var clients = services.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = services.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        await using var db = server.Context();

        foreach (var app in applications)
        {
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = app.Scope, Resources = { app.Audience } });
            var web = await clients.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = app.ClientId, ClientType = ClientTypes.Confidential, ClientSecret = SecurityProtocolFixture.Secret,
                ConsentType = ConsentTypes.Implicit, RedirectUris = { new Uri(app.Origin, "callback/login/pandaauth") },
                Permissions =
                {
                    Permissions.Endpoints.Authorization, Permissions.Endpoints.Token, Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken, Permissions.Scopes.Profile, Permissions.Scopes.Email, Permissions.Scopes.Roles,
                    Permissions.ResponseTypes.Code, Permissions.Prefixes.Scope + app.Scope,
                },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            });
            await clients.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = app.Audience, ClientType = ClientTypes.Confidential, ClientSecret = SecurityProtocolFixture.Secret,
                Permissions = { Permissions.Endpoints.Introspection },
            });
            db.RegisteredApplications.Add(new RegisteredApplication
            {
                Key = app.Key, DisplayName = app.Name, AdminUrl = app.Admin.AbsoluteUri, Status = RegisteredApplication.EnabledStatus,
            });
            db.RegisteredApplicationBindings.AddRange(
                new() { ApplicationKey = app.Key, Kind = "client", Identifier = app.ClientId, ClientRecordId = await clients.GetIdAsync(web) },
                new() { ApplicationKey = app.Key, Kind = "resource", Identifier = app.Audience });
            db.RegisteredApplicationAdministrators.Add(new() { ApplicationKey = app.Key, Subject = server.UserId });
            db.RegisteredApplicationRoles.Add(new() { ApplicationKey = app.Key, RoleKey = "admin", DisplayName = "Admin" });
            db.RegisteredApplicationRoleResources.Add(new() { ApplicationKey = app.Key, RoleKey = "admin", Audience = app.Audience });
            db.RegisteredApplicationRoleDelegations.Add(new() { ApplicationKey = app.Key, RoleKey = "admin", Subject = server.UserId });
            db.RegisteredApplicationRoleGrants.Add(new() { ApplicationKey = app.Key, RoleKey = "admin", Subject = server.UserId });
        }
        await db.SaveChangesAsync();

        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaAuthApplicationDelegationApi.Scope, Resources = { PandaAuthApplicationDelegationApi.Audience },
        });
        await clients.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = PandaAuthApplicationDelegationApi.ClientId, ClientType = ClientTypes.Confidential,
            ClientSecret = SecurityProtocolFixture.Secret, ConsentType = ConsentTypes.Implicit,
            RedirectUris = { new Uri(Authority, "app-access/callback/login/pandaauth") },
            Permissions =
            {
                Permissions.Endpoints.Authorization, Permissions.Endpoints.Token, Permissions.GrantTypes.AuthorizationCode,
                Permissions.ResponseTypes.Code, Permissions.Prefixes.Scope + PandaAuthApplicationDelegationApi.Scope,
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        });
    }

    private static WebApplicationFactory<DemoApplication::Program> Sample(Application app, LocalRouting router) =>
        new WebApplicationFactory<DemoApplication::Program>().WithWebHostBuilder(builder =>
        {
            Configure(builder, router, Path.GetFullPath(Path.Combine(TestDirectory(), "../../samples/PandaAuth.DemoClient")));
            builder.UseSetting("ApplicationAdmin:ApplicationKey", app.Key);
            builder.UseSetting("ApplicationAdmin:DisplayName", app.Name);
            builder.UseSetting("ApplicationAdmin:PublicOrigin", app.Origin.AbsoluteUri);
            builder.UseSetting("ApplicationAdmin:WebClientId", app.ClientId);
            builder.UseSetting("ApplicationAdmin:WebClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("ApplicationAdmin:Audience", app.Audience);
            builder.UseSetting("ApplicationAdmin:IntrospectionSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("ApplicationAdmin:Scope", app.Scope);
        });

    private static void Configure(IWebHostBuilder builder, LocalRouting transport, string contentRoot)
    {
        builder.UseEnvironment("Development").UseContentRoot(contentRoot);
        builder.UseSetting("Auth:Issuer", Authority.AbsoluteUri);
        builder.ConfigureServices(services => services.ConfigureAll<HttpClientFactoryOptions>(options =>
            options.HttpMessageHandlerBuilderActions.Add(pipeline => pipeline.AdditionalHandlers.Add(new RoutedCall(transport)))));
    }

    private static string TestDirectory([CallerFilePath] string file = "") => Path.GetDirectoryName(file)!;

    private static async Task<HttpResponseMessage> PostAsync(HttpClient browser, Uri uri, string page, params (string Key, string Value)[] fields)
    {
        using var form = new FormUrlEncodedContent(fields.Select(field => new KeyValuePair<string, string>(field.Key, field.Value))
            .Append(new("__RequestVerificationToken", Input(page, "__RequestVerificationToken"))));
        return await browser.PostAsync(uri, form);
    }

    private static Uri AccessLink(string page)
    {
        var match = Regex.Match(page, "id=\"application-authorization\" href=\"([^\"]+)\"");
        Assert.True(match.Success, "Expected the application administration link.");
        return new Uri(WebUtility.HtmlDecode(match.Groups[1].Value));
    }

    private static string Input(string page, string name)
    {
        var match = Regex.Match(page, $"name=\"{Regex.Escape(name)}\"[^>]*value=\"([^\"]*)\"", RegexOptions.IgnoreCase);
        Assert.True(match.Success, $"Expected a value for {name}.");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    private static async Task<HttpResponseMessage> FollowAsync(HttpClient browser, HttpResponseMessage response)
    {
        for (var count = 0; count < 16 && response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.SeeOther; count++)
        {
            var next = new Uri(response.RequestMessage!.RequestUri!, response.Headers.Location!);
            response.Dispose();
            response = await browser.GetAsync(next);
        }
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return response;
    }

    private sealed class LocalRouting(HttpMessageHandler issuer) : IDisposable
    {
        private readonly HttpMessageInvoker idp = new(issuer);
        private readonly Dictionary<string, HttpMessageInvoker> hosts = new(StringComparer.Ordinal);
        internal bool IntrospectionUnavailable { get; set; }

        internal void Register(string host, HttpMessageHandler handler) => hosts.Add(host, new HttpMessageInvoker(handler));

        internal Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            if (uri.Host == Authority.Host && !uri.AbsolutePath.StartsWith("/app-access", StringComparison.Ordinal))
                return IntrospectionUnavailable && uri.AbsolutePath == PandaAuthEndpoints.Introspection
                    ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)) : idp.SendAsync(request, cancellationToken);
            return hosts[uri.Host].SendAsync(request, cancellationToken);
        }

        public void Dispose()
        {
            idp.Dispose();
            foreach (var host in hosts.Values) host.Dispose();
        }
    }

    private sealed class RoutedCall(LocalRouting router) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            router.SendAsync(request, cancellationToken);
    }

    private sealed class BrowserCookies(LocalRouting router) : HttpMessageHandler
    {
        private readonly CookieContainer jar = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!;
            var cookie = jar.GetCookieHeader(url);
            if (cookie.Length != 0) request.Headers.Add("Cookie", cookie);
            var response = await router.SendAsync(request, cancellationToken);
            if (response.Headers.TryGetValues("Set-Cookie", out var cookies))
                foreach (var value in cookies) jar.SetCookies(url, value);
            response.RequestMessage = request;
            return response;
        }
    }
}
