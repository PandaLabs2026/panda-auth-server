extern alias OasisOwner;
extern alias OasisFixtures;

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using oasis.api;
using oasis.application;
using oasis.domain;
using oasis.infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed partial class OasisMembershipJointTests
{
    private const string Tenant = "t9876";
    private const string Instance = "t9876-oasis";
    private const string OasisIdentityInstance = "panda-oasis-t9876";
    private const string AuthOrigin = "https://t9876-auth.pandacloud.cc/";
    private const string DecisionOrigin = "https://auth-service.fixture.test/";
    private const string OasisOrigin = "https://t9876-oasis.pandacloud.cc/";
    private const string LookupClient = "fixture-qualification-reader";
    private const string QualificationScope = "oasis.admin.qualification.read";
    private const string QualificationAudience = "oasis-admin-qualification-api";
    private const string DecisionClient = "fixture-decision-reader";
    private const string LegacyClient = "fixture-console";
    private const string LegacyScope = "oasis.admin.grants.write";
    private const string LegacyAudience = "fixture-console-api";

    [Fact]
    public async Task Real_Oasis_session_observes_tenant_grant_revoke_outage_and_new_membership()
    {
        Assert.False(string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")),
            "An explicitly isolated Auth PostgreSQL endpoint is required.");
        await using var ownerDatabase = new OasisFixtures::oasis.tests.PgTestSupport.PgDatabaseFixture();
        if (ownerDatabase.Enabled) await ownerDatabase.CreateDatabaseAsync();
        var directory = Directory.CreateTempSubdirectory("oasis-admission-joint-");
        try
        {
            await ExerciseAdmissionAsync(directory.FullName, ownerDatabase.ConnectionString);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task ExerciseAdmissionAsync(string directory, string? oasisPostgres)
    {
        var lookupSecret = RandomNumberGenerator.GetHexString(48);
        var introspectionSecret = RandomNumberGenerator.GetHexString(48);
        var decisionSecret = RandomNumberGenerator.GetHexString(48);
        var legacySecret = RandomNumberGenerator.GetHexString(48);
        var legacyIntrospectionSecret = RandomNumberGenerator.GetHexString(48);
        bool lookupUnavailable = false, decisionUnavailable = false;
        HttpMessageInvoker? authBackchannel = null, oasisBackchannel = null;

        const string authConfig = "Auth:TenantApplicationAdmin:";
        var authSettings = new Dictionary<string, string>
        {
            ["Auth:Issuer"] = AuthOrigin, ["Auth:HttpsRequired"] = "true",
            ["Auth:TenantRouting:Enabled"] = "true",
            ["Auth:TenantRouting:Bindings:0:TenantId"] = Tenant,
            ["Auth:TenantRouting:Bindings:0:Product"] = "PandaAuth",
            ["Auth:TenantRouting:Bindings:0:Zone"] = "",
            [authConfig + "DedicatedTenant"] = Tenant, [authConfig + "WritesEnabled"] = "true",
            [authConfig + "Applications:" + Instance] = "Isolated Oasis",
            [authConfig + "Qualification:Origin"] = OasisOrigin,
            [authConfig + "Qualification:InstanceKey"] = Instance,
            [authConfig + "Qualification:ClientId"] = LookupClient,
            [authConfig + "Qualification:ClientSecret"] = lookupSecret,
            [authConfig + "Decision:Origin"] = DecisionOrigin,
            [authConfig + "Decision:InstanceKey"] = Instance,
            [authConfig + "Decision:ClientId"] = DecisionClient,
        };
        await using var auth = await SecurityProtocolFixture.CreateAsync(services =>
            services.AddHttpClient(nameof(ITenantApplicationAdminQualification))
                .ConfigurePrimaryHttpMessageHandler(() => new Forward((request, ct) =>
                {
                    if (request.RequestUri!.GetLeftPart(UriPartial.Authority) == AuthOrigin.TrimEnd('/'))
                        return authBackchannel!.SendAsync(request, ct);

                    Assert.Equal(OasisOrigin.TrimEnd('/'), request.RequestUri.GetLeftPart(UriPartial.Authority));
                    return lookupUnavailable
                        ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))
                        : oasisBackchannel!.SendAsync(request, ct);
                })), authSettings);
        using var authTransport = new HttpMessageInvoker(auth.Host.Server.CreateHandler());
        authBackchannel = authTransport;

        var adminCallback = new Uri(AuthOrigin + "admin/test-callback");
        await auth.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, adminCallback);
        await auth.RegisterClientAsync(FirstPartyClients.OasisWeb, callbackUri: new Uri(OasisOrigin + "signin-oidc"));
        await auth.EnableTotpAsync();
        var target = new PandaUser { UserName = "joint-member", Email = "joint-member@example.test", EmailConfirmed = true };
        var targetPassword = "Aa!9" + RandomNumberGenerator.GetHexString(48);
        using (var scope = auth.Host.Services.CreateScope())
        {
            var services = scope.ServiceProvider;
            Assert.True((await services.GetRequiredService<UserService>().CreateAsync(target, targetPassword)).Succeeded);
            var apps = services.GetRequiredService<IOpenIddictApplicationManager>();
            var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
            foreach (var (client, secret, scopeName, audience) in new[]
            {
                (LookupClient, lookupSecret, QualificationScope, QualificationAudience),
                (DecisionClient, decisionSecret, PandaAuthTenantApplicationAdminApi.DecisionScope, PandaAuthTenantApplicationAdminApi.DecisionAudience),
                (LegacyClient, legacySecret, LegacyScope, LegacyAudience),
            })
            {
                await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = scopeName, Resources = { audience } });
                await apps.CreateAsync(new OpenIddictApplicationDescriptor
                {
                    ClientId = client, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                    Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + scopeName },
                });
            }
            foreach (var (audience, secret) in new[] { (QualificationAudience, introspectionSecret), (LegacyAudience, legacyIntrospectionSecret) })
            {
                await apps.CreateAsync(new OpenIddictApplicationDescriptor
                {
                    ClientId = audience, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                    Permissions = { Permissions.Endpoints.Introspection },
                });
            }
        }

        const string binding = "Oasis:IdentityBinding:";
        const string lookup = "Oasis:TenantApplicationAdminQualification:";
        const string admission = "Oasis:TenantApplicationAdmin:";
        var oasisSettings = new Dictionary<string, string?>
        {
            ["Oasis:Persistence:Provider"] = oasisPostgres is null ? "Sqlite" : "Npgsql",
            ["Oasis:Persistence:Sqlite:ConnectionString"] = "Data Source=" + Path.Combine(directory, "owner.db") + ";Pooling=False",
            ["Oasis:Persistence:Npgsql:ConnectionString"] = oasisPostgres,
            ["OASIS_DEPLOYMENT_MODE"] = "Single",
            ["Oasis:Seed:Enabled"] = "false", ["Oasis:BackgroundJobs:Backup:Enabled"] = "false",
            ["Oasis:Auth:Oidc:Issuer"] = AuthOrigin, ["Oasis:Auth:Oidc:ClientId"] = FirstPartyClients.OasisWeb,
            ["Oasis:Auth:Oidc:ClientSecret"] = SecurityProtocolFixture.Secret,
            [binding + "Enabled"] = "true", [binding + "Issuer"] = AuthOrigin,
            [binding + "PlatformTenantId"] = Tenant, [binding + "InstanceId"] = OasisIdentityInstance, [admission + "InstanceKey"] = Instance, [binding + "PublicOrigin"] = OasisOrigin,
            [lookup + "Enabled"] = "true", [lookup + "ServiceOrigin"] = OasisOrigin, [lookup + "CallerClientId"] = LookupClient,
            [lookup + "IntrospectionClientId"] = QualificationAudience, [lookup + "IntrospectionClientSecret"] = introspectionSecret,
            [admission + "AdmissionSource"] = "PandaAuth", [admission + "DecisionOrigin"] = DecisionOrigin,
            [admission + "DecisionClientId"] = DecisionClient, [admission + "DecisionClientSecret"] = decisionSecret,
        };
        var ownerUser = Guid.NewGuid();
        var qualification = Guid.NewGuid();
        var legalEntityId = Guid.NewGuid();
        const string legalEntityName = "Fixture legal entity";
        var salesApp = new Application(Guid.NewGuid(), "Isolated Sales", "", BuiltInAppKeys.SalesWorkbench);
        var ownedAccount = Guid.NewGuid();
        var seedConfiguration = new ConfigurationBuilder().AddInMemoryCollection(oasisSettings).Build();
        var seed = new ServiceCollection().AddLogging().AddSingleton<IConfiguration>(seedConfiguration);
        seed.AddOasisInfrastructure(seedConfiguration);
        Guid workspace;
        await using (var services = seed.BuildServiceProvider())
        {
            await services.GetRequiredService<IDatabaseInitializer>().InitializeAsync();
            await services.GetRequiredService<IUserRepository>().AddAsync(new User(ownerUser, target.Email!, "Isolation member",
                providerIssuer: AuthOrigin, providerSubject: target.Id));
            workspace = (await services.GetRequiredService<ITenantStore>().CreateDefaultAsync("Isolated Oasis", ownerUser)).Id;
            var seededMembers = services.GetRequiredService<ITenantMemberRepository>();
            await seededMembers.AddAsync(new TenantMember(qualification, workspace, ownerUser, null, null, MembershipStatus.Active));
            await services.GetRequiredService<IApplicationRepository>().AddAsync(salesApp);
            var now = DateTimeOffset.UtcNow;
            await services.GetRequiredService<ITenantAppEnablementRepository>().AddAsync(new TenantAppEnablement(
                Guid.NewGuid(), workspace, salesApp.Id, TenantAppEnablementStatus.Active, ownerUser, now, now));
            await seededMembers.AddAsync(new TenantMember(Guid.NewGuid(), workspace, ownerUser, salesApp.Id,
                """["sales_rep"]""", MembershipStatus.Active));
            var people = services.GetRequiredService<IPersonRepository>();
            var salesperson = new Person(Guid.NewGuid(), "Isolation salesperson", workspace, userId: ownerUser);
            var otherOwner = new Person(Guid.NewGuid(), "Other salesperson", workspace);
            await people.AddAsync(salesperson);
            await people.AddAsync(otherOwner);
            var dueAt = now.AddDays(-2);
            var accounts = services.GetRequiredService<IAccountRepository>();
            await accounts.AddAsync(new Account(ownedAccount, salesApp.Id, "My customer", nextActionNote: "Call back",
                nextActionDueAt: dueAt, ownerPersonId: salesperson.Id, tenantId: workspace));
            await accounts.AddAsync(new Account(Guid.NewGuid(), salesApp.Id, "Another customer", nextActionNote: "Call back",
                nextActionDueAt: dueAt, ownerPersonId: otherOwner.Id, tenantId: workspace));
            await services.GetRequiredService<ILegalEntityRepository>()
                .AddAsync(new LegalEntity(legalEntityId, workspace, legalEntityName));
        }
        oasisSettings[binding + "WorkspaceTenantId"] = workspace.ToString();
        const string legacySettings = "Oasis:PlatformAdminAccess:";
        oasisSettings[legacySettings + "ManagementEnabled"] = "true";
        oasisSettings[legacySettings + "Issuer"] = AuthOrigin;
        oasisSettings[legacySettings + "OperatorIssuer"] = AuthOrigin;
        oasisSettings[legacySettings + "WorkspaceId"] = workspace.ToString();
        oasisSettings[legacySettings + "Audience"] = LegacyAudience;
        oasisSettings[legacySettings + "ManagementClientId"] = LegacyClient;
        oasisSettings[legacySettings + "IntrospectionClientId"] = LegacyAudience;
        oasisSettings[legacySettings + "IntrospectionClientSecret"] = legacyIntrospectionSecret;
        var configured = new ConfigurationBuilder().AddInMemoryCollection(oasisSettings).Build();
        await using var oasis = new WebApplicationFactory<OasisOwner::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                foreach (var source in config.Sources.OfType<JsonConfigurationSource>().ToArray()) config.Sources.Remove(source);
                config.AddInMemoryCollection(oasisSettings);
            });
            builder.ConfigureServices(services =>
            {
                services.AddOasisOidcAuth(configured);
                services.AddPlatformAdminAccess(configured);
                services.AddTenantApplicationAdminQualification(configured);
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                services.PostConfigureAll<HttpClientFactoryOptions>(options => options.HttpMessageHandlerBuilderActions.Add(client =>
                    client.PrimaryHandler = new Forward((request, ct) =>
                    {
                        var authority = request.RequestUri!.GetLeftPart(UriPartial.Authority);
                        if (authority == DecisionOrigin.TrimEnd('/'))
                            return decisionUnavailable
                                ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))
                                : authTransport.SendAsync(request, ct);
                        Assert.Equal(AuthOrigin.TrimEnd('/'), authority);
                        return authTransport.SendAsync(request, ct);
                    })));
            });
        });
        using var oasisTransport = new HttpMessageInvoker(oasis.Server.CreateHandler());
        oasisBackchannel = oasisTransport;

        using var member = oasis.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(OasisOrigin), AllowAutoRedirect = false, HandleCookies = true,
        });
        using var memberAuth = auth.Browser();
        memberAuth.BaseAddress = new Uri(AuthOrigin);
        var probe = "/api/v1/auth/admin-access?workspaceId=" + workspace;
        var protectedRead = $"/api/v1/core/employees/{Guid.NewGuid()}?tenantId={workspace}";
        await CheckAsync(member, probe, HttpStatusCode.Unauthorized);
        await SignInMemberAsync(member, memberAuth, target.UserName!, targetPassword);

        using var admin = auth.Browser();
        admin.BaseAddress = new Uri(AuthOrigin);
        var tokens = await auth.IssueAsync(admin, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope, callbackUri: adminCallback);
        admin.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("access_token").GetString());
        var grantPath = PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, target.Id);
        using var consoleMachine = auth.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(AuthOrigin), AllowAutoRedirect = false, HandleCookies = false,
        });
        using var consoleToken = await consoleMachine.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["client_id"] = LegacyClient,
            ["client_secret"] = legacySecret, ["scope"] = LegacyScope,
        }));
        Assert.Equal(HttpStatusCode.OK, consoleToken.StatusCode);
        using var console = oasis.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(OasisOrigin), AllowAutoRedirect = false, HandleCookies = false,
        });
        console.DefaultRequestHeaders.Authorization = new("Bearer",
            (await consoleToken.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString());

        using var ownerScope = oasis.Services.CreateScope();
        var ownerServices = ownerScope.ServiceProvider;
        var legacy = ownerServices.GetRequiredService<OasisAdminAccessUseCase>();
        var legacyStore = ownerServices.GetRequiredService<IOasisAdminAccessStore>();
        var snapshot = await DrainAndReadLegacyGrantAsync(ownerServices, workspace, ownerUser, auth.UserId, async ct =>
        {
            using var rejected = await console.PutAsJsonAsync(
                $"/internal/platform-admin/v1/workspaces/{workspace}/grants/{OasisAdminAccessUseCase.PermissionKey}/{ownerUser}", new
                {
                    state = "revoked", operationId = Guid.NewGuid(), reason = "Fixture write during cutover", expectedVersion = 1,
                    operatorIssuer = AuthOrigin, operatorSubject = auth.UserId,
                }, ct);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, rejected.StatusCode);
            Assert.Equal("PLATFORM_GRANTS_FROZEN", (await rejected.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("code").GetString());
        });
        Assert.Equal((workspace, AuthOrigin, target.Id, qualification),
            (snapshot.TenantId, snapshot.IdentityIssuer, snapshot.IdentitySubject, snapshot.QualificationId));
        Assert.True(await legacy.HasAccessAsync(workspace, ownerUser, AuthOrigin, target.Id, default));
        await CheckAsync(member, probe, HttpStatusCode.Forbidden);
        var migratedOperation = await ChangeAsync(true, 0);
        await using (var migrated = auth.Context())
        {
            var row = await migrated.TenantApplicationAdminOperations.SingleAsync(item => item.OperationId == migratedOperation);
            Assert.Equal(snapshot.IdentitySubject, row.Subject);
            Assert.Equal(snapshot.QualificationId, row.QualificationId);
        }
        await CheckAsync(member, probe, HttpStatusCode.OK);
        var personalQueue = $"/api/v1/tenant-apps/{salesApp.Id}/sales/personal-follow-ups?tenantId={workspace}";
        await CheckPersonalQueueAsync();
        await CheckBusinessAccessAsync();
        decisionUnavailable = true;
        await CheckAsync(member, protectedRead, HttpStatusCode.ServiceUnavailable, "OASIS_ADMIN_ACCESS_UNAVAILABLE");
        await CheckBusinessAccessAsync();
        await CheckPersonalQueueAsync();
        decisionUnavailable = false;
        lookupUnavailable = true;
        var revokedOperation = await ChangeAsync(false, 1);
        await CheckAsync(member, probe, HttpStatusCode.Forbidden);
        await CheckAsync(member, protectedRead, HttpStatusCode.Forbidden, "OASIS_ADMIN_ACCESS_DENIED");
        await CheckPersonalQueueAsync();
        Assert.True(await legacy.HasAccessAsync(workspace, ownerUser, AuthOrigin, target.Id, default));
        await using (var revocation = auth.Context())
        {
            var committed = await revocation.TenantApplicationAdminOperations.SingleAsync(item => item.OperationId == revokedOperation);
            Assert.Equal((Tenant, Instance, snapshot.IdentitySubject, false), (committed.Tenant, committed.InstanceKey, committed.Subject, committed.Active));
            var carryBack = new OasisAdminChange(false, snapshot.Version, committed.OperationId,
                "Fixture carries back committed revocation", AuthOrigin, committed.ActorSubject);
            Assert.Equal(OasisAdminChangeStatus.Accepted, (await legacy.ChangeAsync(workspace, ownerUser, carryBack, default)).Status);
            Assert.Equal(OasisAdminChangeStatus.Accepted, (await legacy.ChangeAsync(workspace, ownerUser, carryBack, default)).Status);
            Assert.Equal(committed.OperationId, (await legacyStore.LatestAsync(workspace, ownerUser, default))?.Id);
            Assert.False(await legacy.HasAccessAsync(workspace, ownerUser, AuthOrigin, target.Id, default));
        }
        lookupUnavailable = false;
        await ChangeAsync(true, 2);
        await CheckAsync(member, probe, HttpStatusCode.OK);

        var members = ownerServices.GetRequiredService<ITenantMemberRepository>();
        var qualifications = ownerServices.GetRequiredService<IMemberQualificationStore>();
        var current = await members.GetByTenantAndUserAsync(workspace, ownerUser);
        await qualifications.ChangeAsync(workspace, null, ownerUser, ownerUser, current, false, "Fixture leaves", DateTimeOffset.UtcNow, default);
        await CheckAsync(member, probe, HttpStatusCode.Forbidden);
        var ended = await members.GetByTenantAndUserAsync(workspace, ownerUser);
        await qualifications.ChangeAsync(workspace, null, ownerUser, ownerUser, ended, true, "Fixture rejoins", DateTimeOffset.UtcNow, default);
        Assert.NotEqual(qualification, (await members.GetByTenantAndUserAsync(workspace, ownerUser))!.CurrentQualificationId);
        await CheckAsync(member, probe, HttpStatusCode.Forbidden);
        Assert.False(await legacy.HasAccessAsync(workspace, ownerUser, AuthOrigin, target.Id, default));

        async Task CheckPersonalQueueAsync()
        {
            using var response = await member.GetAsync(personalQueue);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var queue = await response.Content.ReadFromJsonAsync<JsonElement>();
            var action = Assert.Single(queue.GetProperty("overdue").EnumerateArray());
            Assert.Equal(ownedAccount, action.GetProperty("sourceId").GetGuid());
            Assert.Empty(queue.GetProperty("today").EnumerateArray());
            Assert.Empty(queue.GetProperty("tomorrow").EnumerateArray());
        }

        await using var audit = auth.Context();
        var entries = await audit.TenantApplicationAdminOperations.OrderBy(row => row.Revision).ToListAsync();
        Assert.Equal(new[] { true, false, true }, entries.Select(row => row.Active));
        Assert.All(entries, row => Assert.Equal((Tenant, Instance, target.Id, auth.UserId),
            (row.Tenant, row.InstanceKey, row.Subject, row.ActorSubject)));

        async Task CheckBusinessAccessAsync()
        {
            using var response = await member.GetAsync($"/api/v1/core/legal-entities/{legalEntityId}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var entity = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(legalEntityId, entity.GetProperty("id").GetGuid());
            Assert.Equal(legalEntityName, entity.GetProperty("name").GetString());
            Assert.False(entity.GetProperty("canEdit").GetBoolean());
        }

        async Task<Guid> ChangeAsync(bool active, long revision)
        {
            var operation = Guid.NewGuid();
            var change = new TenantApplicationAdminChange(active, revision, operation);
            using var challenge = await admin.PutAsJsonAsync(grantPath, change);
            Assert.Equal(HttpStatusCode.Forbidden, challenge.StatusCode);
            Assert.True(challenge.Headers.Contains(MfaOperationGrantGate.GrantRequiredHeader));
            var operationBinding = await challenge.Content.ReadFromJsonAsync<JsonElement>();
            await using var db = auth.Context();
            await db.TotpFactors.Where(row => row.UserId == auth.UserId)
                .ExecuteUpdateAsync(update => update.SetProperty(row => row.LastAcceptedTimeStep, (long?)null));
            using var grant = await admin.PostAsJsonAsync("/admin-api/mfa-grants", new
            {
                operation = operationBinding.GetProperty("operation").GetString(), targetId = operationBinding.GetProperty("targetId").GetString(),
                parameters = operationBinding.GetProperty("parameters"), currentPassword = auth.AdminPassword, totpCode = auth.CurrentTotpCode(),
            });
            Assert.Equal(HttpStatusCode.OK, grant.StatusCode);
            var proof = (await grant.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("grantId").GetGuid();
            using var request = new HttpRequestMessage(HttpMethod.Put, grantPath) { Content = JsonContent.Create(change) };
            request.Headers.Add(MfaOperationGrantGate.GrantHeader, proof.ToString());
            using var response = await admin.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(new(active, revision + 1), await response.Content.ReadFromJsonAsync<TenantApplicationAdminState>());
            return operation;
        }
    }

    private static async Task<OasisAdminAccessOperation> DrainAndReadLegacyGrantAsync(IServiceProvider services, Guid workspace,
        Guid user, string operatorSubject, Func<CancellationToken, Task> verifyFrozen)
    {
        var access = services.GetRequiredService<OasisAdminAccessUseCase>();
        var store = services.GetRequiredService<IOasisAdminAccessStore>();
        var transactions = services.GetRequiredService<ITransactionalExecutor>();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var written = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var operation = Guid.NewGuid();
        var inFlight = transactions.ExecuteAsync(async ct =>
        {
            var result = await access.ChangeAsync(workspace, user,
                new(true, null, operation, "Fixture legacy grant", AuthOrigin, operatorSubject), ct);
            Assert.Equal(OasisAdminChangeStatus.Accepted, result.Status);
            written.SetResult();
            await finish.Task.WaitAsync(ct);
        }, deadline.Token);

        async Task<OasisAdminAccessOperation> AfterDrainAsync()
        {
            await inFlight;
            var snapshot = await store.LatestAsync(workspace, user, deadline.Token);
            Assert.NotNull(snapshot);
            Assert.Equal(operation, snapshot.Id);
            Assert.True(snapshot.Active);
            return snapshot;
        }

        var frozenSnapshot = AfterDrainAsync();
        try
        {
            await written.Task.WaitAsync(deadline.Token);
            await verifyFrozen(deadline.Token);
            Assert.False(frozenSnapshot.IsCompleted);
        }
        finally
        {
            finish.TrySetResult();
            await inFlight;
        }
        return await frozenSnapshot;
    }

    private static async Task SignInMemberAsync(HttpClient member, HttpClient auth, string name, string password)
    {
        using var challenge = await member.GetAsync("/api/v1/auth/oidc/challenge");
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var authorize = challenge.Headers.Location!.PathAndQuery;
        using var authorization = await auth.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        using var page = await auth.GetAsync(authorization.Headers.Location!.PathAndQuery);
        var csrf = Regex.Match(await page.Content.ReadAsStringAsync(), "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(csrf.Success);
        using var login = await auth.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf.Groups[1].Value),
            ["UserName"] = name, ["Password"] = password, ["ReturnUrl"] = authorize,
        }));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        using var code = await auth.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, code.StatusCode);
        var callback = code.Headers.Location!;
        Assert.Equal(OasisOrigin + "signin-oidc", callback.GetLeftPart(UriPartial.Path));
        Assert.Contains("code", QueryHelpers.ParseQuery(callback.Query).Keys);
        using var session = await member.GetAsync(callback);
        Assert.Equal(HttpStatusCode.Redirect, session.StatusCode);
        Assert.Contains(session.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("__Host-Oasis.Auth=", StringComparison.Ordinal));
    }

    private static async Task CheckAsync(HttpClient member, string path, HttpStatusCode expected, string? code = null)
    {
        using var response = await member.GetAsync(path);
        Assert.Equal(expected, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        if (code is not null)
            Assert.Equal(code, (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
    }
}
