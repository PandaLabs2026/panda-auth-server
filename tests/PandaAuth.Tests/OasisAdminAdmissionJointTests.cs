extern alias OasisHost;
extern alias OasisFixtures;

using System.Net;
using System.Net.Http.Json;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Playwright;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using oasis.api;
using oasis.application;
using oasis.domain;
using oasis.infrastructure;
using oasis.infrastructure.Sqlite;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed partial class OasisIdentityJointTests
{
    private const string AdmissionInstance = "owned-admission-fixture";
    private const string AdmissionApp = "oasis";
    private const string AdmissionRole = "admin";
    private const string DecisionClient = "joint-decision-client";
    private const string DecisionScope = "oasis.admin.decision.read";
    private const string DecisionAudience = "joint-oasis-decision-api";
    private const string LookupClient = "joint-qualification-client";

    [PostgresFact]
    public async Task OasisAdminAdmission_Uses_real_tenant_grant_revoke_and_member_qualification()
    {
        using var certificate = Certificate();
        await using var authProxy = await HttpsProxy.StartAsync(certificate);
        await using var oasisProxy = await HttpsProxy.StartAsync(certificate);
        var issuer = authProxy.Origin + "/";
        var lookupSecret = RandomNumberGenerator.GetHexString(40);
        var introspectionSecret = RandomNumberGenerator.GetHexString(40);
        var decisionSecret = RandomNumberGenerator.GetHexString(40);
        const string binding = "Auth:ApplicationQualifications:Bindings:0:";
        var authSettings = new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer,
            ["Auth:RateLimit:MfaChallengeAccountPerMinute"] = "15",
            ["Auth:RateLimit:MfaChallengeIpPerMinute"] = "15",
            [binding + "ApplicationKey"] = AdmissionApp,
            [binding + "RoleKey"] = AdmissionRole,
            [binding + "InstanceKey"] = AdmissionInstance,
            [binding + "QualificationOrigin"] = oasisProxy.Origin,
            [binding + "LookupClientId"] = LookupClient,
            [binding + "LookupClientSecret"] = lookupSecret,
            [binding + "LookupScope"] = TenantApplicationAdminQualificationEndpoints.QualificationScope,
            [binding + "DecisionClientId"] = DecisionClient,
            [binding + "DecisionScope"] = DecisionScope,
            [binding + "DecisionAudience"] = DecisionAudience,
        };

        var qualificationCalls = new ConcurrentQueue<string>();
        await using var auth = await SecurityProtocolFixture.CreateAsync(settings: authSettings, configure: services =>
            services.ConfigureAll<HttpClientFactoryOptions>(options => options.HttpMessageHandlerBuilderActions.Add(builder =>
            {
                if (builder.Name?.EndsWith("ApplicationQualificationClient", StringComparison.Ordinal) == true)
                {
                    builder.PrimaryHandler = new HttpClientHandler
                    {
                        AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                        ServerCertificateCustomValidationCallback = (request, peer, _, _) =>
                            request.RequestUri?.IsLoopback == true && peer?.Thumbprint == certificate.Thumbprint,
                    };
                    builder.AdditionalHandlers.Add(new QualificationBackchannel(qualificationCalls));
                }
            })));
        using var authBridge = new HttpClient(auth.Host.Server.CreateHandler());
        authProxy.Client = authBridge;
        await auth.EnableTotpAsync();
        await auth.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await auth.RegisterClientAsync(FirstPartyClients.OasisWeb);
        var target = new PandaUser
        {
            UserName = "joint-member", Email = "joint-member@example.test", EmailConfirmed = true,
        };
        var targetPassword = "Aa!9" + RandomNumberGenerator.GetHexString(40);
        await RegisterAdmissionFixturesAsync(auth, target, targetPassword, oasisProxy.Origin,
            lookupSecret, introspectionSecret, decisionSecret);
        var oldRevoked = new PandaUser { UserName = "legacy-revoked", Email = "legacy-revoked@example.test", EmailConfirmed = true };
        var oldStale = new PandaUser { UserName = "legacy-stale", Email = "legacy-stale@example.test", EmailConfirmed = true };
        using (var scope = auth.Host.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(oldRevoked)).Succeeded);
            Assert.True((await users.CreateAsync(oldStale)).Succeeded);
        }

        // The dedicated Oasis lane uses its fixture-owned PostgreSQL. Ordinary HTTP runs use its retained SQLite fixture.
        await using var database = new OasisFixtures::oasis.tests.PgTestSupport.PgDatabaseFixture();
        if (database.Enabled) await database.CreateDatabaseAsync();
        await using var sqlite = database.Enabled ? null : await OasisFixtures::oasis.tests.SqliteTestHelpers.OpenInitializedConnectionAsync();
        var setup = new Dictionary<string, string?>
        {
            ["Oasis:Persistence:Provider"] = database.Enabled ? "Npgsql" : "Sqlite",
            ["Oasis:Persistence:Npgsql:ConnectionString"] = database.ConnectionString,
            ["Oasis:Persistence:Sqlite:ConnectionString"] = "Data Source=:memory:",
            ["Oasis:Auth:Oidc:Issuer"] = issuer,
            ["Oasis:Auth:Oidc:ClientId"] = FirstPartyClients.OasisWeb,
            ["Oasis:Auth:Oidc:ClientSecret"] = SecurityProtocolFixture.Secret,
            ["OASIS_DEPLOYMENT_MODE"] = "Single",
            ["Oasis:Seed:Enabled"] = "false",
            ["Oasis:BackgroundJobs:Backup:Enabled"] = "false",
            ["Oasis:IdentityBinding:Enabled"] = "true",
            ["Oasis:IdentityBinding:Issuer"] = issuer,
            ["Oasis:IdentityBinding:PlatformTenantId"] = "t0000",
            ["Oasis:IdentityBinding:InstanceId"] = AdmissionInstance,
            ["Oasis:IdentityBinding:PublicOrigin"] = oasisProxy.Origin,
            ["Oasis:TenantApplicationAdmin:QualificationsEnabled"] = "true",
            ["Oasis:TenantApplicationAdmin:ServiceOrigin"] = oasisProxy.Origin,
            ["Oasis:TenantApplicationAdmin:CallerClientId"] = LookupClient,
            ["Oasis:TenantApplicationAdmin:IntrospectionSecret"] = introspectionSecret,
            ["Oasis:TenantApplicationAdmin:AdmissionSource"] = "PandaAuth",
            ["Oasis:TenantApplicationAdmin:DecisionOrigin"] = authProxy.Origin,
            ["Oasis:TenantApplicationAdmin:DecisionClientId"] = DecisionClient,
            ["Oasis:TenantApplicationAdmin:DecisionClientSecret"] = decisionSecret,
            ["Oasis:PlatformAdminAccess:ManagementEnabled"] = "false",
        };
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(setup).Build();
        var seed = new ServiceCollection().AddLogging().AddSingleton<IConfiguration>(configuration);
        seed.AddOasisInfrastructure(configuration);
        if (sqlite is not null) seed.Replace(ServiceDescriptor.Singleton(new SqliteConnectionProvider(sqlite)));
        var userId = Guid.NewGuid();
        var qualificationId = Guid.NewGuid();
        Guid workspaceId;
        await using (var services = seed.BuildServiceProvider())
        {
            await services.GetRequiredService<IDatabaseInitializer>().InitializeAsync();
            await services.GetRequiredService<IUserRepository>().AddAsync(new User(userId, target.Email!, "Joint member",
                providerSubject: target.Id, providerIssuer: issuer));
            workspaceId = (await services.GetRequiredService<ITenantStore>().CreateDefaultAsync("Owned workspace", userId)).Id;
            await services.GetRequiredService<ITenantMemberRepository>().AddAsync(
                new TenantMember(qualificationId, workspaceId, userId, null, null, MembershipStatus.Active));
        }
        setup["Oasis:IdentityBinding:WorkspaceTenantId"] = workspaceId.ToString();
        var hostConfiguration = new ConfigurationBuilder().AddInMemoryCollection(setup).Build();
        var backchannel = new AuthBackchannel(auth);
        await using var oasis = new WebApplicationFactory<OasisHost::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development").ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(setup));
            builder.ConfigureTestServices(services =>
            {
                if (sqlite is not null) services.Replace(ServiceDescriptor.Singleton(new SqliteConnectionProvider(sqlite)));
                // Minimal-host test configuration providers may be applied after these registrations read their options.
                services.AddOasisOidcAuth(hostConfiguration);
                services.AddPlatformAdminAccess(hostConfiguration);
                services.AddTenantApplicationAdminQualifications(hostConfiguration);
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                services.AddSingleton<IHttpClientFactory>(backchannel);
            });
        });
        using var oasisBridge = new HttpClient(oasis.Server.CreateHandler());
        oasisProxy.Client = oasisBridge;
        var endpoints = oasis.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToArray();
        Assert.Contains(endpoints,
            endpoint => endpoint.RoutePattern.RawText == PandaAuthApplicationQualificationApi.Prefix + "/{instanceKey}/qualification");
        Assert.DoesNotContain(endpoints, endpoint => endpoint.RoutePattern.RawText?.StartsWith("/internal/platform-admin/", StringComparison.Ordinal) == true);
        var snapshot = await PrepareLegacySnapshotAsync(oasis.Services, workspaceId, userId, issuer, oldRevoked, oldStale);
        Assert.Equal((issuer, target.Id, qualificationId), (snapshot.IdentityIssuer, snapshot.IdentitySubject, snapshot.QualificationId));

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new()
        {
            Headless = true, ExecutablePath = Environment.GetEnvironmentVariable("PANDALABS_TEST_CHROMIUM"),
        });
        await using var context = await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true });
        var probe = oasisProxy.Origin + "/api/v1/auth/admin-access?workspaceId=" + workspaceId;
        Assert.Equal(401, await ProbeAsync());
        var page = await context.NewPageAsync();
        var navigations = new ConcurrentQueue<string>();
        page.Response += (_, response) =>
        {
            if (response.Request.IsNavigationRequest)
                navigations.Enqueue($"{new Uri(response.Url).AbsolutePath} ({response.Status})");
        };
        Assert.Equal(200, (await page.GotoAsync(oasisProxy.Origin + "/api/v1/auth/oidc/challenge"))!.Status);
        var form = context.APIRequest.CreateFormData();
        form.Set("UserName", target.UserName!);
        form.Set("Password", targetPassword);
        form.Set("ReturnUrl", await page.Locator("input[name='ReturnUrl']").InputValueAsync());
        form.Set("__RequestVerificationToken", await page.Locator("input[name='__RequestVerificationToken']").InputValueAsync());
        await using var signIn = await context.APIRequest.PostAsync(authProxy.Origin + "/account/login",
            new() { Form = form, MaxRedirects = 0 });
        if (signIn.Status != 302)
        {
            await using var db = auth.Context();
            var outcome = await db.LoginLogs.OrderByDescending(log => log.Id).Select(log => log.FailureReason).FirstOrDefaultAsync();
            Assert.Fail($"PandaAuth sign-in returned {signIn.Status}. {outcome ?? "No audit failure"}.");
        }
        var location = new Uri(new Uri(authProxy.Origin), signIn.Headers["location"]);
        await page.GotoAsync(location.AbsoluteUri, new() { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90000 });
        Assert.True(page.Url.StartsWith(oasisProxy.Origin + "/", StringComparison.Ordinal)
            && (await context.CookiesAsync(oasisProxy.Origin)).Any(item => item.Name == "__Host-Oasis.Auth"),
            "Oasis sign-in did not create a session. Navigation: " + string.Join(", ", navigations));
        var cookie = await SessionCookieAsync();

        using var admin = auth.Browser();
        var tokens = await auth.IssueAsync(admin, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope);
        admin.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(403, await ProbeAsync());
        await ChangeAsync(granted: true, expectedQualification: snapshot.QualificationId);
        Assert.Equal(200, await ProbeAsync());
        var write = await page.EvaluateAsync<JsonElement>("""
            async path => {
              const csrf = document.cookie.match(/(?:^|;\s*)\.Oasis\.CSRF\.Token=([^;]*)/);
              const response = await fetch(path, {method:'POST', headers:{
                'Content-Type':'application/json', 'X-CSRF-TOKEN':decodeURIComponent(csrf?.[1] || '')
              }, body:JSON.stringify({pairs:[]})});
              return {status:response.status, code:(await response.json()).code};
            }
            """, "/api/v1/tenants/" + workspaceId + "/employee-account-links/commit");
        Assert.Equal(403, write.GetProperty("status").GetInt32());
        Assert.Equal("ACCESS_DENIED", write.GetProperty("code").GetString());
        await ChangeAsync(granted: false);
        Assert.Equal(403, await ProbeAsync());
        Assert.Equal(cookie, await SessionCookieAsync());

        var audit = (await admin.GetFromJsonAsync<AdminPageResult<AdminAuditLogEntry>>(
            PandaAuthAdminApi.AuditAdmin + "?action=" + AdminAuditAction.ApplicationSetRoleGrant))!;
        Assert.Equal(2, audit.Total);
        Assert.All(audit.Items, item =>
        {
            Assert.Equal(auth.UserId, item.ActorUserId);
            Assert.Equal(AdmissionApp, item.TargetId);
            Assert.Contains(target.Id, item.Detail);
            Assert.Contains(qualificationId.ToString(), item.Detail);
        });
        using (var lastOperation = JsonDocument.Parse(audit.Items.MaxBy(item => item.Id)!.Detail!))
            Assert.False(lastOperation.RootElement.GetProperty("granted").GetBoolean());
        var legacy = oasis.Services.GetRequiredService<OasisAdminAccessUseCase>();
        Assert.Equal("active", (await legacy.GetAsync(workspaceId, userId, default))?.State);
        var preserveRevocation = new OasisAdminChange(false, snapshot.Version, Guid.NewGuid(), "Carry back confirmed revocation", issuer, auth.UserId);
        Assert.Equal(OasisAdminChangeStatus.Accepted, (await legacy.ChangeAsync(workspaceId, userId, preserveRevocation, default)).Status);
        Assert.Equal("revoked", (await legacy.GetAsync(workspaceId, userId, default))?.State);
        var staleRestore = preserveRevocation with { Active = true, OperationId = Guid.NewGuid() };
        Assert.Equal(OasisAdminChangeStatus.Conflict, (await legacy.ChangeAsync(workspaceId, userId, staleRestore, default)).Status);

        await ChangeAsync(granted: true);
        Assert.Equal(200, await ProbeAsync());
        backchannel.DecisionUnavailable = true;
        Assert.Equal(503, await ProbeAsync());
        await using (var business = await context.APIRequest.GetAsync(oasisProxy.Origin + "/api/v1/auth/me"))
            Assert.Equal(200, business.Status);
        backchannel.DecisionUnavailable = false;

        var membership = oasis.Services.GetRequiredService<ITenantMemberRepository>();
        var qualifications = oasis.Services.GetRequiredService<IMemberQualificationStore>();
        var current = await membership.GetByTenantAndUserAsync(workspaceId, userId);
        await qualifications.ChangeAsync(workspaceId, null, userId, userId, current, false, "Fixture ends membership", DateTimeOffset.UtcNow, default);
        Assert.Equal(403, await ProbeAsync());
        var ended = await membership.GetByTenantAndUserAsync(workspaceId, userId);
        await qualifications.ChangeAsync(workspaceId, null, userId, userId, ended, true, "Fixture rejoins member", DateTimeOffset.UtcNow, default);
        Assert.NotEqual(qualificationId, (await membership.GetByTenantAndUserAsync(workspaceId, userId))!.CurrentQualificationId);
        await ChangeAsync(granted: true, expectedQualification: snapshot.QualificationId, expected: HttpStatusCode.Conflict);
        Assert.Equal(403, await ProbeAsync());

        await using (var db = auth.Context())
        {
            var subjects = new[] { oldRevoked.Id, oldStale.Id };
            Assert.False(await db.RegisteredApplicationRoleGrants.AnyAsync(grant => grant.ApplicationKey == AdmissionApp && subjects.Contains(grant.Subject)));
        }

        async Task<int> ProbeAsync()
        {
            await using var response = await context.APIRequest.GetAsync(probe);
            return response.Status;
        }

        async Task<string> SessionCookieAsync()
            => (await context.CookiesAsync(oasisProxy.Origin)).Single(item => item.Name == "__Host-Oasis.Auth").Value;

        async Task ChangeAsync(bool granted, Guid? expectedQualification = null, HttpStatusCode expected = HttpStatusCode.NoContent)
        {
            using var response = await auth.SetApplicationRoleGrantAsync(admin, AdmissionApp, AdmissionRole, target.Id, granted, expectedQualification);
            Assert.True(response.StatusCode == expected,
                $"Grant change expected {(int)expected} but returned {(int)response.StatusCode}. Qualification exchanges: {string.Join(", ", qualificationCalls)}");
        }
    }

    private static async Task<OasisAdminAccessOperation> PrepareLegacySnapshotAsync(IServiceProvider services,
        Guid workspaceId, Guid allowedUser, string issuer, PandaUser revokedAccount, PandaUser staleAccount)
    {
        var access = services.GetRequiredService<OasisAdminAccessUseCase>();
        var users = services.GetRequiredService<IUserRepository>();
        var members = services.GetRequiredService<ITenantMemberRepository>();
        var changes = services.GetRequiredService<IMemberQualificationStore>();
        var revoked = await AddMemberAsync(revokedAccount);
        var stale = await AddMemberAsync(staleAccount);
        foreach (var id in new[] { allowedUser, revoked, stale })
            Assert.Equal(OasisAdminChangeStatus.Accepted, (await access.ChangeAsync(workspaceId, id, Legacy(true), default)).Status);
        Assert.Equal(OasisAdminChangeStatus.Accepted, (await access.ChangeAsync(workspaceId, revoked, Legacy(false, 1), default)).Status);
        var oldMembership = await members.GetByTenantAndUserAsync(workspaceId, stale);
        await changes.ChangeAsync(workspaceId, null, stale, allowedUser, oldMembership, false, "End stale qualification", DateTimeOffset.UtcNow, default);
        var endedMembership = await members.GetByTenantAndUserAsync(workspaceId, stale);
        await changes.ChangeAsync(workspaceId, null, stale, allowedUser, endedMembership, true, "Rejoin with a new qualification", DateTimeOffset.UtcNow, default);

        var rows = await access.ListAsync(workspaceId, 0, 20, default);
        Assert.Equal(3, rows.Count);
        var effective = Assert.Single(rows, row => row.State == "active");
        Assert.Equal(allowedUser, effective.UserId);
        Assert.All(rows.Where(row => row.UserId != allowedUser), row => Assert.Equal("revoked", row.State));
        var snapshot = await services.GetRequiredService<IOasisAdminAccessStore>().FindOperationAsync(effective.OperationId, default);
        Assert.NotNull(snapshot);
        Assert.Equal(effective.Version, snapshot.Version);
        return snapshot;

        async Task<Guid> AddMemberAsync(PandaUser account)
        {
            var id = Guid.NewGuid();
            await users.AddAsync(new User(id, account.Email!, account.UserName!, providerSubject: account.Id, providerIssuer: issuer));
            await members.AddAsync(new TenantMember(Guid.NewGuid(), workspaceId, id, null, null, MembershipStatus.Active));
            return id;
        }

        static OasisAdminChange Legacy(bool active, int? version = null)
            => new(active, version, Guid.NewGuid(), "Legacy fixture operation", "https://console.example.test/", "test-operator");
    }

    private static async Task RegisterAdmissionFixturesAsync(SecurityProtocolFixture auth, PandaUser target, string password,
        string oasisOrigin, string lookupSecret, string introspectionSecret, string decisionSecret)
    {
        using var scope = auth.Host.Services.CreateScope();
        var services = scope.ServiceProvider;
        Assert.True((await services.GetRequiredService<UserService>().CreateAsync(target, password)).Succeeded);
        var clients = services.GetRequiredService<IOpenIddictApplicationManager>();
        var web = (await clients.FindByClientIdAsync(FirstPartyClients.OasisWeb))!;
        var descriptor = new OpenIddictApplicationDescriptor();
        await clients.PopulateAsync(descriptor, web);
        descriptor.RedirectUris.Add(new Uri(oasisOrigin + "/signin-oidc"));
        await clients.UpdateAsync(web, descriptor);

        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        var qualificationScope = TenantApplicationAdminQualificationEndpoints.QualificationScope;
        var qualificationAudience = TenantApplicationAdminQualificationEndpoints.QualificationAudience;
        foreach (var (name, audience) in new[] { (qualificationScope, qualificationAudience), (DecisionScope, DecisionAudience) })
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { audience } });
        foreach (var (client, secret, permission) in new[] { (LookupClient, lookupSecret, qualificationScope), (DecisionClient, decisionSecret, DecisionScope) })
            await clients.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = client, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + permission },
            });
        await clients.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = qualificationAudience, ClientSecret = introspectionSecret, ClientType = ClientTypes.Confidential,
            Permissions = { Permissions.Endpoints.Introspection },
        });

        const string businessAudience = "joint-oasis-business-api";
        await using var db = auth.Context();
        db.RegisteredApplications.Add(new()
        {
            Key = AdmissionApp, Status = RegisteredApplication.EnabledStatus, DisplayName = "Oasis", AdminUrl = oasisOrigin + "/admin/",
        });
        db.RegisteredApplicationBindings.Add(new()
        {
            ApplicationKey = AdmissionApp, Kind = RegisteredApplicationBinding.Resource, Identifier = businessAudience,
        });
        db.RegisteredApplicationRoles.Add(new()
        {
            ApplicationKey = AdmissionApp, RoleKey = AdmissionRole, DisplayName = "Admin", Protected = true,
        });
        db.RegisteredApplicationRoleResources.Add(new()
        {
            ApplicationKey = AdmissionApp, RoleKey = AdmissionRole, Audience = businessAudience,
        });
        await db.SaveChangesAsync();
    }

    private sealed class QualificationBackchannel(ConcurrentQueue<string> calls) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            calls.Enqueue(uri.AbsolutePath);
            var response = await base.SendAsync(request, ct);
            calls.Enqueue($"{uri.AbsolutePath} ({(int)response.StatusCode}, no-store={response.Headers.CacheControl?.NoStore})");
            return response;
        }
    }
}
