extern alias AccountWeb;
extern alias AccountAdmin;
extern alias IdentityWorkspace;

using System.Diagnostics;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.TestHost;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
using Xunit.Abstractions;

namespace PandaAuth.Tests;

public sealed partial class PandaAccountBrowserJointTests(ITestOutputHelper output)
{
    private const string Issuer = "https://auth.pandacloud.cc/";
    private const string AccountOrigin = "https://account.pandacloud.cc/";
    private const string Client = "panda-account-web";
    private const string OperatorSubject = "ffe34276d82143239ca92c6a581e8007";
    private const string OperatorClient = "panda-account-admin-web";
    private const string SessionSecret = "synthetic-public-account-browser-session-secret";
    private static readonly string ShellSecret = new('s', 43);
    private static readonly string ActionSecret = new('a', 43);

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public Task BrowserRegistersAndSubscribesThroughRealServices(bool emailOnly) => RunJointAsync(unified: false, emailOnly);

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public Task PlatformAccountOpensPublicAccountCenterWithTheSameSubject(bool emailOnly) => RunJointAsync(unified: true, emailOnly);

    [PostgresTheory]
    [InlineData("public-security")]
    [InlineData("public-security-zh")]
    [InlineData("public-rotation-lost")]
    [InlineData("public-rotation")]
    [InlineData("public-totp-password")]
    [InlineData("public-totp-email")]
    [InlineData("public-credentials")]
    [InlineData("public-recovery")]
    public Task AccountSecurityUsesNewPublicRegistration(string journey) =>
        RunJointAsync(unified: true, emailOnly: true, hostedSecurity: true, publicJourney: journey);

    [SalesNominationBrowserFact]
    public Task PublicSalesNomineeConfirmsThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, hostedSecurity: true, publicJourney: "sales-administrator");

    [SalesNominationBrowserFact]
    public Task PublicSalesNomineeDeclinesThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, hostedSecurity: true, publicJourney: "sales-administrator-decline");

    [PostgresFact]
    public Task AccountSecurityUsesSameOriginLoginAndServerBundle() =>
        RunJointAsync(unified: true, emailOnly: true, hostedSecurity: true);

    [PostgresFact]
    public Task AccountSecurityReturnsToTheOriginalBrowserSession() =>
        RunJointAsync(unified: true, emailOnly: false, hostedSecurity: true);

    [PostgresFact]
    public Task IdentityRoleChangeUsesTheIssuerAndSurvivesBrowserReturn() =>
        RunJointAsync(unified: true, emailOnly: false, identityAdmin: true);

    [PostgresFact]
    public Task ExpiredRoleEvidenceRequiresFreshLoginAndNewPreview() =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: "roles-expired");

    [PostgresTheory]
    [InlineData("dual-identity")]
    [InlineData("dual-business")]
    public Task DualAdmissionNeverRestoresARegrantedWorkspaceInTheOldSession(string journey) =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: journey);

    [PostgresTheory]
    [InlineData("orders-identity")]
    [InlineData("orders-business")]
    public Task DualWorkspaceOrdersFollowOriginalBusinessGrant(string journey) =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: journey);

    [PostgresFact]
    public Task HostedRolePreviewDefersPreparationUntilExplicitContinuation() =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: "roles-defer");

    [PostgresFact]
    public Task InlinePublicRoleChangesStayOnAccount() =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: "roles-inline");

    [PostgresTheory]
    [InlineData(true)]
    [InlineData(false)]
    public Task PublicRoleChangesRequireTheOriginalLoginAtTheIssuer(bool loginAtIssuer) =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, roleLoginAtIssuer: loginAtIssuer);

    [PostgresFact]
    public Task CloudRoleSelfAtIssuer() => RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: true, publicJourney: "self-cloud");
    [PostgresFact]
    public Task IdentityOnlyOperatorGrantsBusinessAccessThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true);

    [PostgresFact]
    public Task IdentityGrantDoesNotAssignRolesAndCanBeRevokedThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, identityGrant: true);

    [PostgresFact]
    public Task IdentityOnlyOperatorGrantsCloudAccessThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, cloud: true);

    [PostgresFact]
    public Task IdentityOnlyOperatorGrantsPandaMadeAdmissionThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, made: true);

    [PostgresFact]
    public Task PersonalLoginReusesSessionForIdentityAdminAndLogsOutBoth() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, personalFirst: true);

    [PostgresFact]
    public Task IdentityAdminCreatesPendingAccountWithoutGrants() =>
        RunJointAsync(true, true, identityAdmin: true, roleLoginAtIssuer: false, publicJourney: "pending-user");

    private sealed class BrowserRelease : ISingleAdminRelease
    {
        internal SingleAdminBatch? Batch { get; set; }
        public Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct) => Task.FromResult(Batch);
    }

    // Only the migration fixture has an in-memory approval. Use its existing in-transaction
    // rechecks to observe revocation from a separate connection. This does not serialize logout.
    private sealed class BrowserSubmitRelease(BrowserRelease approval, PandaAuthDbContext db,
        SessionRevocationService sessions, Func<string?> login, Func<CancellationToken, Task>? logout,
        bool afterSave) : ISingleAdminRelease
    {
        public async Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct)
        {
            if (logout is not null && (!afterSave || db.ChangeTracker.Entries<ApplicationGrant>().Any()))
            {
                await logout(ct);
                logout = null;
            }
            if (db.Database.CurrentTransaction is not null &&
                (login() is not { } sid || await sessions.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, sid, ct)))
                return null;
            return await approval.ReadApprovedAsync(ct);
        }
    }

    [PostgresTheory]
    [InlineData("original")]
    [InlineData("missing-login")]
    [InlineData("missing-shell")]
    [InlineData("new-login")]
    [InlineData("new-shell")]
    [InlineData("withdrawn")]
    [InlineData("revoked")]
    [InlineData("late-logout")]
    [InlineData("after-save")]
    public Task M2BrowserSubmit(string scenario) =>
        RunJointAsync(true, true, identityAdmin: true, migration: true, single: true, publicJourney: scenario);

    [PostgresFact]
    public Task SingleAdminMigratesOwnApprovedGrantsThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, migration: true, single: true);

    [PostgresFact]
    public Task LegacyOperatorMigratesOnlyApprovedGrantThroughAccount() =>
        RunJointAsync(unified: true, emailOnly: true, identityAdmin: true, migration: true);

#if PRODUCT_SESSION_JOINT
    [PostgresTheory]
    [InlineData("exit-account")]
    [InlineData("exit-oasis")]
    [InlineData("exit-bamboo")]
    public Task SharedProductSessionLogout(string journey) =>
        RunJointAsync(true, true, oasisFirst: false, publicJourney: journey);
#endif

    [PostgresFact]
    public Task AccountDevicesMenuLogoutRequiresExplicitLogin() =>
        RunJointAsync(unified: true, emailOnly: true, devices: true, publicJourney: "devices-menu");

    [PostgresFact]
    public Task AccountDevicesRevokeOnlyTheOtherBrowser() =>
        RunJointAsync(unified: true, emailOnly: true, hostedSecurity: true, devices: true);

    [PostgresFact]
    public Task BusinessEditorSavesDraftsWithoutPublishing() =>
        RunJointAsync(true, false, publicJourney: "drafts");

    [PostgresFact]
    public Task OrganizationQueriesDoNotRequireRecentMfa() =>
        RunJointAsync(true, false, publicJourney: "provisioning-read");

    private async Task RunJointAsync(bool unified, bool emailOnly, bool hostedSecurity = false, bool identityAdmin = false, bool organizations = false, string? productSocket = null, bool personalFirst = false, bool? oasisFirst = null, bool migration = false, bool cloud = false, bool made = false, bool devices = false, bool single = false, bool identityGrant = false, bool? roleLoginAtIssuer = null, string? publicJourney = null)
    {
        var withdrawn = publicJourney switch
        {
            "dual-identity" or "orders-identity" => ApplicationGrant.IdentityAdmin,
            "dual-business" or "orders-business" => ApplicationGrant.AccountAdmin,
            _ => null
        };
        var inline = publicJourney is "roles-inline" or "roles-expired" or "roles-defer";
        var selfCloud = publicJourney == "self-cloud";
        var reader = new PandaRole { Name = selfCloud ? "cloud-admin" : "reader" };
        var drafts = publicJourney == "drafts";
        var provisioningRead = publicJourney == "provisioning-read";
        var salesDecision = publicJourney is "sales-administrator" or "sales-administrator-decline";
        var release = new BrowserRelease();
        var confirmed = false;
        string? submittedLogin = null;
        Func<CancellationToken, Task>? signOut = null;
        // Experiment only. This delegate is local to the current TestServer request.
        // It is not a wire protocol, nor can an incoming header supply a verdict.
        var migrationCheck = single && publicJourney is not null
            ? new AsyncLocal<Func<HostedAdminRedemption, bool>?>() : null;
        var oasisLogin = oasisFirst.HasValue;
        var products = publicJourney is "exit-account" or "exit-oasis" or "exit-bamboo";
        var independent = identityAdmin && emailOnly && !migration;
        var candidate = Guid.NewGuid().ToString("N");
        var accountSecurity = hostedSecurity && emailOnly;
        var renewPassword = publicJourney is "public-rotation" or "public-rotation-lost" or "public-totp-password";
        var sharedLogin = independent || oasisLogin || devices || accountSecurity;
        var sameOrigin = (migration || sharedLogin) && roleLoginAtIssuer != true;
        var grantActions = independent && !roleLoginAtIssuer.HasValue;
        var webRoot = Required("PANDA_ACCOUNT_WEB_ROOT");
        var orderRead = publicJourney is "orders-identity" or "orders-business";
        var isolatedOnly = hostedSecurity || (identityAdmin && !orderRead) || oasisLogin || devices || provisioningRead;
        var billing = new Uri(salesDecision ? Required("PANDA_ACCOUNT_TEST_SALES_REGISTRY_ORIGIN") :
            isolatedOnly ? "http://127.0.0.1:1/" : Required("ACCOUNT_TEST_URL"));
        var hostedAssets = hostedSecurity && !accountSecurity ? Path.Combine(Required("PANDA_AUTH_HOSTED_ME_ROOT"), "src/PandaAuth.Me/wwwroot/me") : null;
        if (hostedAssets is not null) Assert.True(File.Exists(Path.Combine(hostedAssets, "index.html")));
        Assert.True(billing.IsLoopback);
        if (salesDecision)
        {
            Assert.Equal(Uri.UriSchemeHttp, billing.Scheme);
            Assert.Equal("127.0.0.1", billing.Host);
            Assert.Equal("/", billing.PathAndQuery);
            Assert.Empty(billing.UserInfo);
            Assert.Empty(billing.Fragment);
        }
        if (independent || (!identityAdmin && !drafts && !organizations && !provisioningRead)) Assert.True(File.Exists(Path.Combine(webRoot, "src/PandaAuth.Me/wwwroot/me/index.html")));
        var mail = new PublicRegistrationProtocolTests.RegistrationMail();
        var clock = new FixtureClock();
        var journey = new ConcurrentQueue<string>();
        var returnReceipts = new ConcurrentQueue<bool>();
        await using var auth = await SecurityProtocolFixture.CreateAsync(services =>
        {
            if (inline) services.AddSingleton(new ReviewedRole(reader.Id, "reader", "fixture-v1"));
            if (migrationCheck is not null)
                services.AddScoped<ISingleAdminRelease>(provider => new BrowserSubmitRelease(release,
                    provider.GetRequiredService<PandaAuthDbContext>(), provider.GetRequiredService<SessionRevocationService>(),
                    () => submittedLogin, signOut, publicJourney == "after-save"));
            else if (single) services.AddSingleton<ISingleAdminRelease>(release);
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
            if (identityAdmin)
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddSingleton<IStartupFilter>(new LoopbackPeer());
            }
        }, new Dictionary<string, string>
        {
            ["ProvisioningDirectory:AccountToken"] = organizations ? Required("JOINT_DIRECTORY") : null!,
            ["ProvisioningDirectory:OasisToken"] = organizations ? Required("JOINT_TARGET") : null!,
            ["Auth:Issuer"] = Issuer, ["Auth:HttpsRequired"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = unified.ToString(),
            ["Auth:EmailLogin:AccountAdminEnabled"] = (independent || migration).ToString(),
            ["Auth:EmailLogin:PandaMadeAdminEnabled"] = made.ToString(),
            ["Auth:ApplicationGrants:ManagePandaMadeAdmin"] = made.ToString(),
            ["Auth:EmailLogin:CloudConsoleWebEnabled"] = cloud.ToString(),
            ["Auth:ApplicationGrants:ManageCloudConsole"] = cloud.ToString(),
            ["IdentityWorkspace:GrantMigrationOnly"] = migration.ToString(),
            ["IdentityWorkspace:EmailActivationUsers"] = (publicJourney == "pending-user").ToString(),
            ["IdentityWorkspace:SingleAdminMigration"] = single.ToString(),
            ["IdentityWorkspace:GrantActionsOnly"] = grantActions.ToString(),
            [$"Auth:ApplicationGrants:Migration:{ApplicationGrant.AccountAdmin}"] = single ? OperatorSubject : migration ? candidate : "",
            [$"Auth:ApplicationGrants:Migration:{ApplicationGrant.IdentityAdmin}"] = single ? OperatorSubject : "",
            ["Auth:EmailLogin:AccountWebEnabled"] = sharedLogin.ToString(),
            ["Auth:EmailLogin:BambooWebEnabled"] = products.ToString(),
            ["Profile:CurrentVerifiedEmailClients"] = products ? "bamboo-web" : null!,
            ["Auth:EmailLogin:OasisSharedWebEnabled"] = oasisLogin.ToString(),
            ["Auth:ApplicationGrants:AdminShell"] = independent.ToString(),
            ["Auth:ApplicationGrants:Operators"] = grantActions || migration ? OperatorSubject : "",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = independent.ToString(),
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = independent.ToString(),
            [LoginSessionService.AccountSsoKey] = sharedLogin.ToString(),
            [LoginSessionService.DeviceDetailsKey] = devices.ToString(),
            [PandaAuthSessionApi.SharedLogoutEnabled] = (sharedLogin || migrationCheck is not null).ToString(),
            ["Auth:EmailLogin:PublicEnabled"] = (emailOnly && !sharedLogin).ToString(),
            ["Auth:EmailLogin:PlatformEnabled"] = (emailOnly && !sharedLogin).ToString(),
            [AuthorizationController.SuppressLegacyNameKey] = emailOnly.ToString(),
            [PublicRegistrationController.EnabledConfiguration] = "true",
            ["Auth:PublicRegistration:ClientAllowlist"] = Client,
            ["Profile:Enabled"] = "true", ["Profile:AllowedClients:0"] = Client,
            ["Profile:PasswordSessionRenewal"] = renewPassword.ToString(),
            ["Profile:HostedSecurityBundle"] = accountSecurity ? Required("PANDA_AUTH_HOSTED_SECURITY_BUNDLE") : "",
            ["Profile:HostedSecurityClientId"] = hostedSecurity ? Client : "",
            ["Profile:HostedSecurityReturnUri"] = hostedSecurity ? AccountOrigin + "me/security" : "",
            [HostedOperationProof.EnabledKey] = salesDecision.ToString(),
            ["IdentityWorkspace:CloudRoleOnly"] = selfCloud.ToString(),
            ["IdentityWorkspace:CloudRoleRevision"] = selfCloud ? "test-1" : "",
            ["IdentityWorkspace:CloudRoleId"] = selfCloud ? reader.Id : "",
            ["Auth:CloudAdminSubject"] = selfCloud ? OperatorSubject : "",
            ["IdentityWorkspace:ActionChannelSecret"] = identityAdmin ? ActionSecret : "",
        }, userId: OperatorSubject);
        await RegisterClientAsync(auth);
        if (salesDecision)
        {
            using var setup = auth.Host.Services.CreateScope();
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            var actor = (await users.FindByIdAsync(OperatorSubject))!;
            actor.Audience = AccountAudience.Public;
            Assert.True((await users.UpdateAsync(actor)).Succeeded);
            await auth.EnableTotpAsync(administrator: false);
        }
        string? roleTarget = null;
        if (identityAdmin)
        {
            var accountAssets = Path.Combine(auth.Host.Services.GetRequiredService<IWebHostEnvironment>().WebRootPath, "account");
            Directory.CreateDirectory(accountAssets);
            File.Copy(Path.Combine(AppContext.BaseDirectory, "Fixtures/PandaAccount/hosted-admin-action.js"),
                Path.Combine(accountAssets, "hosted-admin-action.js"));
            await RegisterIdentityAdminCallbackAsync(auth);
            await auth.EnableTotpAsync();
            using var setup = auth.Host.Services.CreateScope();
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            if (independent)
            {
                var actor = (await users.FindByIdAsync(OperatorSubject))!;
                actor.Audience = selfCloud ? AccountAudience.Platform : AccountAudience.Public;
                Assert.True((await users.UpdateAsync(actor)).Succeeded);
                var store = setup.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
                Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 0, "bootstrap", default));
                if (withdrawn is not null)
                    Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.AccountAdmin, true, 0, "bootstrap", default));
            }
            var roles = setup.ServiceProvider.GetRequiredService<RoleService>();
            Assert.True((await roles.CreateAsync(reader)).Succeeded);
            var target = new PandaUser { Id = candidate, Email = "browser-role-target@example.test",
                EmailConfirmed = independent || migration, UserName = "browser-role-target",
                Audience = migration ? AccountAudience.Platform : AccountAudience.Public };
            Assert.True((await users.CreateAsync(target, auth.AdminPassword)).Succeeded);
            roleTarget = selfCloud ? OperatorSubject : target.Id;
            if (single)
            {
                Assert.True((await users.AddToRoleAsync(target, PandaAuthRoles.Admin)).Succeeded);
                release.Batch = await SingleAdminTransactionTests.CreateBatchAsync(
                    setup.ServiceProvider.GetRequiredService<PandaAuthDbContext>(), OperatorSubject, target.Id,
                    clock.GetUtcNow().ToUnixTimeSeconds());
            }
        }

        using var authTransport = new HttpMessageInvoker(auth.Host.Server.CreateHandler());
#if ORGANIZATION_JOINT
#if PRODUCT_SESSION_JOINT
        using var bambooKeys = products ? new FixtureDirectory() : null;
        using var bambooChannel = products ? auth.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(Issuer), HandleCookies = false, AllowAutoRedirect = false,
        }) : null;
        await using var bamboo = products ? await BambooInternetJointTests.BrowserHostAsync(auth,
            Required("PANDA_BAMBOO_INTERNET_DIST"), bambooKeys!.Path, bambooChannel!) : null;
        if (bamboo is not null) await bamboo.StartAsync();
        using var bambooTransport = bamboo is null ? null : new HttpMessageInvoker(bamboo.GetTestServer().CreateHandler());
#endif
        await using var oasisDatabase = oasisLogin ? await SessionDatabase.CreateAsync() : null;
        await using var oasis = oasisDatabase is null ? null :
            await OrganizationBridge.SharedHostAsync(auth, authTransport, billing, oasisDatabase.ConnectionString);
        using var oasisTransport = oasis is null ? null : new HttpMessageInvoker(oasis.Server.CreateHandler());
        if (oasisDatabase is not null) await oasisDatabase.VerifySchemaAsync();
        await using var bridge = organizations ? await OrganizationBridge.StartAsync(auth, authTransport, productSocket!) : null;
#endif
        await using var web = new WebApplicationFactory<AccountWeb::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Development).UseContentRoot(Path.Combine(webRoot, "src/PandaAuth.Me"));
            builder.UseSetting("Auth:Issuer", Issuer);
            builder.UseSetting("Auth:IdpInternalBaseAddress", Issuer);
            builder.UseSetting(PandaAuthSessionApi.SharedLogoutEnabled, sharedLogin.ToString());
            builder.UseSetting("Auth:PublicAccounts", "true");
            builder.UseSetting("Auth:ClientId", Client);
            builder.UseSetting("Auth:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("Auth:SessionState:ClientId", PublicWebClientRegistrationCommand.AccountSessionClient);
            builder.UseSetting("Auth:SessionState:ClientSecret", SessionSecret);
            builder.UseSetting("Auth:DataProtectionKeyPath", "");
            builder.UseSetting("Profile:Enabled", "true");
            builder.UseSetting("AccountCenter:PublicOrigin", AccountOrigin);
            builder.UseSetting("AccountCenter:UseStandaloneRoutes", "true");
            builder.UseSetting("AccountCenter:RegistrationEnabled", "true");
            if (salesDecision)
            {
                builder.UseSetting("AccountCenter:SalesAdministratorOffers:ReadEnabled", "true");
                builder.UseSetting("AccountCenter:SalesAdministratorOffers:DecisionsEnabled", "true");
                builder.UseSetting("AccountCenter:SalesAdministratorOffers:RegistryOrigin", billing.AbsoluteUri);
                builder.UseSetting("AccountCenter:SalesAdministratorOffers:RegistryToken", Required("PANDA_ACCOUNT_TEST_SALES_REGISTRY_TOKEN"));
            }
            if (hostedSecurity)
            {
                builder.UseSetting("AccountCenter:PasswordSessionRenewal", renewPassword.ToString());
                builder.UseSetting("AccountCenter:HostedSecurityEnabled", "true");
                builder.UseSetting("AccountCenter:HostedSecuritySameOrigin", accountSecurity.ToString());
            }
            else if (!identityAdmin && !drafts && !organizations && !provisioningRead && !oasisLogin && !devices)
            {
                builder.UseSetting("AccountCenter:CatalogueUrl", billing.AbsoluteUri);
                builder.UseSetting("AccountCenter:CatalogueToken", Required("ACCOUNT_TEST_TOKEN"));
                if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_ACCOUNT_TEST_STATUS_CONTROL")))
                    builder.UseSetting("AccountCenter:CatalogueStatusToken", Required("ACCOUNT_TEST_STATUS_TOKEN"));
                builder.UseSetting("AccountCenter:BillingUrl", billing.AbsoluteUri);
                builder.UseSetting("AccountCenter:BillingToken", Required("ACCOUNT_TEST_BILLING_TOKEN"));
            }
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureServices(services =>
            {
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                services.ConfigureAll<HttpClientFactoryOptions>(options => options.HttpMessageHandlerBuilderActions.Add(
                    http => http.AdditionalHandlers.Add(new RouteAuthBackchannel(authTransport, billing, accountWeb: true))));
            });
        });
        using var webTransport = (identityAdmin && !independent) || drafts || organizations || provisioningRead ? null : new HttpMessageInvoker(web.Server.CreateHandler());
        HttpMessageInvoker? cleanupTransport = null;
        using var adminKeys = new FixtureDirectory();
        using var adminBackchannel = new HttpClient(new RouteAuthBackchannel(authTransport, billing)
        {
            InnerHandler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false },
        });
        await using var admin = new WebApplicationFactory<AccountAdmin::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Development).UseContentRoot(Required("PANDA_ACCOUNT_ADMIN_ROOT"));
            builder.UseSetting("Admin:RequireApplicationGrants", independent.ToString());
            builder.UseSetting("Admin:SharedLogoutEnabled", independent.ToString());
            if (independent) builder.UseSetting("Admin:IdentityWorkspaceInternalOrigin", "http://127.0.0.1:5213/");
            builder.UseSetting("Admin:PublicOrigin", AccountOrigin);
            builder.UseSetting("Admin:OperationsOrigin", billing.AbsoluteUri);
            builder.UseSetting("Admin:OperationsToken", isolatedOnly ? new string('f', 64) : Required("ACCOUNT_TEST_OPERATIONS_TOKEN"));
            if (organizations) builder.UseSetting("Admin:ProvisioningToken", Required("JOINT_ADMIN"));
            if (provisioningRead) builder.UseSetting("Admin:ProvisioningToken", new string('d', 64));
            if (identityAdmin) builder.UseSetting("Admin:IdentityWorkspaceSecret", ShellSecret);
            builder.UseSetting("Auth:ClientId", OperatorClient);
            builder.UseSetting("Auth:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("Auth:DataProtectionKeyPath", adminKeys.Path);
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureServices(services =>
            {
                if (identityAdmin) services.AddSingleton<IStartupFilter>(new LoopbackPeer());
                services.ConfigureAll<HttpClientFactoryOptions>(options =>
                    options.HttpMessageHandlerBuilderActions.Add(http =>
                        http.AdditionalHandlers.Add(new RouteAuthBackchannel(authTransport, billing, cleanup: () => cleanupTransport,
                            provisioningRead: provisioningRead))));
                services.PostConfigure<OpenIdConnectOptions>("PandaAuth", options =>
                {
                    options.Backchannel = adminBackchannel;
                    options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                        Issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                        new HttpDocumentRetriever(adminBackchannel));
                    if (single)
                    {
                        options.Events.OnTicketReceived = context =>
                        {
                            Assert.True(context.Properties!.UpdateTokenValue("expires_at", DateTimeOffset.UtcNow.AddSeconds(-1).ToString("o")));
                            return Task.CompletedTask;
                        };
                    }
                });
            });
        });
        using var adminTransport = hostedSecurity || oasisLogin || devices ? null : new HttpMessageInvoker(admin.Server.CreateHandler());
        using var workspaceKeys = new FixtureDirectory();
        var rejectedSession = new RejectedSession();
        await using var workspace = identityAdmin ? new WebApplicationFactory<IdentityWorkspace::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Development).UseContentRoot(workspaceKeys.Path);
            builder.UseSetting("IdentityWorkspace:PublicOrigin", AccountOrigin);
            builder.UseSetting("IdentityWorkspace:Issuer", Issuer);
            builder.UseSetting("IdentityWorkspace:ShellOrigin", "http://127.0.0.1:5212/");
            builder.UseSetting("IdentityWorkspace:AuthApiOrigin", "http://127.0.0.1:5200/");
            builder.UseSetting("IdentityWorkspace:KeyDirectory", workspaceKeys.Path);
            builder.UseSetting("IdentityWorkspace:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("IdentityWorkspace:ShellSecret", ShellSecret);
            builder.UseSetting("IdentityWorkspace:ActionChannelSecret", ActionSecret);
            builder.UseSetting("IdentityWorkspace:CloudRoleOnly", selfCloud.ToString());
            builder.UseSetting("IdentityWorkspace:GrantMigrationOnly", migration.ToString());
            builder.UseSetting("IdentityWorkspace:SingleAdminMigration", single.ToString());
            builder.UseSetting("IdentityWorkspace:GrantActionsOnly", grantActions.ToString());
            builder.UseSetting("IdentityWorkspace:EmailActivationUsers", (publicJourney == "pending-user").ToString());
            builder.UseSetting("IdentityWorkspace:InlineRoles", inline.ToString());
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<IStartupFilter>(new LoopbackPeer());
                services.ConfigureAll<HttpClientFactoryOptions>(options => options.HttpMessageHandlerBuilderActions.Add(
                    http => http.AdditionalHandlers.Add(new IdentityBackchannel(authTransport, adminTransport!, journey, rejectedSession, migrationCheck))));
                services.PostConfigure<OpenIdConnectOptions>("AccountIdentityWorkspaceOidc", options =>
                {
                    options.Backchannel = adminBackchannel;
                    options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                        Issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                        new HttpDocumentRetriever(adminBackchannel));
                });
            });
        }) : null;
        if (migrationCheck is not null) workspace!.Server.PreserveExecutionContext = true;
        using var identityTransport = workspace is null ? null : new HttpMessageInvoker(workspace.Server.CreateHandler());
        cleanupTransport = identityTransport;
        if (publicJourney == "pending-user")
        {
            const string actionsPrefix = "/admin/api/identity/actions/";
            var routes = workspace!.Services.GetRequiredService<Microsoft.AspNetCore.Routing.EndpointDataSource>().Endpoints
                .OfType<Microsoft.AspNetCore.Routing.RouteEndpoint>()
                .Select(endpoint => endpoint.RoutePattern.RawText)
                .Where(pattern => pattern?.StartsWith(actionsPrefix, StringComparison.Ordinal) == true)
                .Order(StringComparer.Ordinal);
            Assert.Equal([actionsPrefix + "csrf", actionsPrefix + "users"], routes);
        }
        using var key = RSA.Create(2048);
        var certificateRequest = new CertificateRequest("CN=auth.pandacloud.cc", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("auth.pandacloud.cc");
        names.AddDnsName("account.pandacloud.cc");
        if (products) names.AddDnsName("bamboo.pandacloud.cc");
        if (oasisLogin) names.AddDnsName("oasis.pandacloud.cc");
        certificateRequest.CertificateExtensions.Add(names.Build());
        using var certificate = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(certificate)));
        await using var gateway = builder.Build();
        var contentTypes = new FileExtensionContentTypeProvider();
        using var sales = oasisLogin
            ? new Microsoft.Extensions.FileProviders.PhysicalFileProvider(Required("PANDA_OASIS_SALES_DIST")) : null;
        if (sales is not null)
        {
            gateway.MapWhen(context => context.Request.Host.Host == "oasis.pandacloud.cc" &&
                context.Request.Path.StartsWithSegments("/sales-workbench"), app =>
            {
                app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = sales, RequestPath = "/sales-workbench" });
                app.UseStaticFiles(new StaticFileOptions { FileProvider = sales, RequestPath = "/sales-workbench" });
            });
        }
        var callbackSizes = new ConcurrentQueue<(int Cookies, int RequestTarget)>();
        var expirePreview = publicJourney switch { "roles-expired" => 1, "pending-user" => 3, _ => 0 };
        gateway.Run(async context =>
        {
            var host = context.Request.Host.Host;
            if (host == "account.pandacloud.cc" && context.Request.Path ==
                (publicJourney == "pending-user" ? "/admin/api/identity/actions/users" : "/admin/api/identity/actions/user-roles/preview")
                && Interlocked.Decrement(ref expirePreview) == 0)
            {
                // Age only the isolated event, leaving both client tokens and their original timestamps intact.
                await using var state = auth.Context();
                var original = await state.AccountBrowserSessions.SingleAsync(s => s.UserId == OperatorSubject);
                original.MfaVerifiedAt = clock.GetUtcNow().ToUnixTimeSeconds() - 601;
                await state.SaveChangesAsync();
                if (publicJourney != "pending-user") clock.Advance();
            }
            if (publicJourney == "pending-user" && expirePreview == -1 &&
                host == "account.pandacloud.cc" && context.Request.Path == "/admin/api/identity/actions/users")
            {
                await using var state = auth.Context();
                var original = await state.AccountBrowserSessions.SingleAsync(s => s.UserId == OperatorSubject);
                original.ExpiresAt = clock.GetUtcNow().AddSeconds(-1);
                await state.SaveChangesAsync();
            }
            if (personalFirst && host == "account.pandacloud.cc" && context.Request.Path == "/me/callback/login/pandaauth")
                callbackSizes.Enqueue((context.Request.Headers.Cookie.ToString().Length,
                    context.Request.Path.Value!.Length + context.Request.QueryString.Value!.Length));
            if (withdrawn is not null && host == "account.pandacloud.cc" && context.Request.Method == "POST" &&
                (context.Request.Path == "/__fixture/withdraw" || context.Request.Path == "/__fixture/regrant"))
            {
                using var scope = auth.Host.Services.CreateScope();
                var store = scope.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
                var enable = context.Request.Path == "/__fixture/regrant";
                var changed = await store.ChangeAsync(OperatorSubject, withdrawn, enable, enable ? 2 : 1,
                    "fixture-operator", context.RequestAborted);
                context.Response.StatusCode = changed is null ? 409 : 204;
                return;
            }
            if (migrationCheck is not null && host == "account.pandacloud.cc")
            {
                if (context.Request.Path == "/account/security/admin-action/confirm" && HttpMethods.IsPost(context.Request.Method))
                    context.Response.OnStarting(() =>
                    {
                        Volatile.Write(ref confirmed, context.Response.StatusCode == 200);
                        return Task.CompletedTask;
                    });
                // Wait until the last CSRF response. Changing earlier could fail before the POST.
                if (context.Request.Path == "/admin/api/identity/actions/csrf" && Volatile.Read(ref confirmed))
                {
                    var cookies = context.Request.Cookies;
                    context.Response.OnStarting(() => ChangeBrowserSessionAsync(context, cookies, auth.Host.Services, admin.Services, publicJourney!));
                }
                if (context.Request.Path == "/admin/api/identity/actions/complete" && HttpMethods.IsPost(context.Request.Method))
                {
                    await using var scope = auth.Host.Services.CreateAsyncScope();
                    var local = CookieRequest(scope, context.Request.Cookies, LoginSessionService.Scheme);
                    var login = await local.AuthenticateAsync(LoginSessionService.Scheme);
                    var tickets = scope.ServiceProvider.GetRequiredService<HostedAdminActionTickets>();
                    var digest = release.Batch!.ApprovedSha256;
                    journey.Enqueue($"login cookie {local.Request.Headers.ContainsKey("Cookie")} valid {login.Succeeded}");
                    var cookies = context.Request.Cookies;
                    journey.Enqueue($"shell cookie {cookies.ContainsKey("__Host-PandaAccountAdmin")}");
                    migrationCheck.Value = input =>
                    {
                        if (login.Principal is not { } browser ||
                            tickets.Read(browser, input.Ticket) is not { Operation: MfaOperations.AdminMigrateOwnGrants } action ||
                            action.MigrationDigest != digest || action.ShellSession != input.ShellSession) return false;
                        submittedLogin = action.LoginSession;
                        if (publicJourney is "late-logout" or "after-save")
                            signOut = async ct =>
                            {
                                // Independent Auth request between the two checks and commit.
                                await using var logout = auth.Host.Services.CreateAsyncScope();
                                var request = CookieRequest(logout, cookies, LoginSessionService.Scheme);
                                await logout.ServiceProvider.GetRequiredService<LoginSessionService>().SignOutAsync(request);
                                var state = logout.ServiceProvider.GetRequiredService<SessionRevocationService>();
                                Assert.True(await state.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, action.LoginSession, ct));
                                journey.Enqueue("revocation committed");
                            };
                        return true;
                    };
                    if (publicJourney == "withdrawn") release.Batch = null;
                }
            }
            if (single && host == "account.pandacloud.cc" && context.Request.Path == "/__fixture/reject-session")
            {
                rejectedSession.RejectCurrent();
                context.Response.StatusCode = 204;
                return;
            }
            var loginHost = sameOrigin ? "account.pandacloud.cc" : "auth.pandacloud.cc";
            // Mirror panda_account_recovery. Only the GET alias rewrites to the public flow.
            if (accountSecurity && host == loginHost)
            {
                if (context.Request.Path.Value is "/login" or "/account/reset-password" or "/account/public/reset-password")
                    context.Request.Headers["X-Panda-Recovery-Page"] = "enabled";
                if (HttpMethods.IsGet(context.Request.Method) && context.Request.Path == "/forgot-password")
                    context.Request.Path = "/account/public/forgot-password";
            }
            if (sameOrigin && host == loginHost && context.Request.Path == "/login")
                context.Request.Path = context.Request.Query["flow"].ToString() switch
                {
                    "email" => "/account/login/email",
                    "public" => "/account/public/login",
                    "public-email" => "/account/public/login/email",
                    _ => "/account/login",
                };
            if (host == (publicJourney is not null ? loginHost : "auth.pandacloud.cc") && context.Request.Path == "/__fixture/mail")
            {
                await context.Response.WriteAsJsonAsync(new { currentProof = mail.CurrentProof, currentAddress = mail.CurrentAddress, proof = mail.Proof, address = mail.Address, notices = mail.Notices, previous = mail.Previous });
                return;
            }
            if (host == loginHost && context.Request.Path == "/__fixture/operator")
            {
                await context.Response.WriteAsJsonAsync(new { password = auth.AdminPassword });
                return;
            }
            if ((identityAdmin || organizations || salesDecision) && host == loginHost && context.Request.Method == "GET"
                && context.Request.Path is var otpPath && (otpPath == "/__fixture/login-code" || otpPath == "/__fixture/action-code"))
            {
                if (salesDecision && otpPath == "/__fixture/action-code")
                {
                    // Let the real TOTP step turn over without moving the Auth clock ahead of Registry.
                    var untilNextStep = 30 - clock.GetUtcNow().ToUnixTimeSeconds() % 30;
                    await Task.Delay(TimeSpan.FromSeconds(untilNextStep + 1), context.RequestAborted);
                }
                else if (selfCloud || otpPath == "/__fixture/action-code") clock.Advance();
                await context.Response.WriteAsJsonAsync(new { code = auth.CurrentTotpCode(clock.GetUtcNow()) });
                return;
            }
            if (hostedAssets is not null && host == "auth.pandacloud.cc" &&
                context.Request.Method == HttpMethods.Get)
            {
                // Same public build as Auth Me. Serve only the hosted entry and its built assets.
                var path = context.Request.Path.Value;
                const string assetPrefix = "/public/me/assets/";
                var name = path == PandaAuthProfileApi.HostedSecurityPage ? "index.html"
                    : path is not null && path.StartsWith(assetPrefix, StringComparison.Ordinal)
                        ? path[assetPrefix.Length..] : null;
                if (name is not null && name == Path.GetFileName(name)
                    && contentTypes.TryGetContentType(name, out var contentType))
                {
                    var file = Path.Combine(hostedAssets, name == "index.html" ? name : "assets/" + name);
                    if (File.Exists(file))
                    {
                        context.Response.ContentType = contentType;
                        await context.Response.SendFileAsync(file, context.RequestAborted);
                        return;
                    }
                }
            }
            // Mirror Account's public entry rewrite. The bundle still uses issuer asset paths.
            if (accountSecurity && host == loginHost)
            {
                if (context.Request.Path == "/me/hosted-security" && context.Request.Method is "GET" or "HEAD")
                    context.Request.Path = PandaAuthProfileApi.HostedSecurityPage;
                else if (context.Request.Path == PandaAuthProfileApi.HostedSecurityPage)
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }
                if (context.Request.Path.StartsWithSegments(PandaAuthProfileApi.HostedSecurityPage) ||
                    context.Request.Path.StartsWithSegments("/account/security/mfa/user"))
                    context.Request.Headers.Cookie = string.Join("; ", context.Request.Headers.Cookie.ToString()
                        .Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                        .Where(pair => !pair.StartsWith("__Host-PandaSecurityHandoff=", StringComparison.Ordinal)));
            }
            var transport = host switch
            {
                "auth.pandacloud.cc" => authTransport,
                "account.pandacloud.cc" when accountSecurity &&
                    context.Request.Path.StartsWithSegments(PandaAuthProfileApi.HostedSecurityPage) => authTransport,
                "account.pandacloud.cc" when sameOrigin && (context.Request.Path.StartsWithSegments("/account")
                    || context.Request.Path.StartsWithSegments("/connect")) => authTransport,
#if ORGANIZATION_JOINT
                "oasis.pandacloud.cc" => oasisTransport,
#if PRODUCT_SESSION_JOINT
                "bamboo.pandacloud.cc" => bambooTransport,
#endif
#endif
                "account.pandacloud.cc" when context.Request.Path.StartsWithSegments("/me") => webTransport,
                "account.pandacloud.cc" when identityAdmin && (context.Request.Path.StartsWithSegments("/admin/api/identity")
                    || context.Request.Path == "/admin/identity/challenge" || context.Request.Path == "/admin/identity/callback/login/pandaauth") => identityTransport,
                "account.pandacloud.cc" when context.Request.Path.StartsWithSegments("/admin") => adminTransport,
                _ => null,
            };
            if (transport is null)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            try
            {
                if (publicJourney == "public-security-zh" && context.Request.Path == "/me/api/security/return")
                {
                    // Chromium may filter Set-Cookie from intercepted responses. Keep only the deletion verdict.
                    context.Response.OnStarting(() =>
                    {
                        returnReceipts.Enqueue(context.Response.StatusCode == 204 &&
                            context.Response.GetTypedHeaders().SetCookie.Any(cookie =>
                                cookie.Name.Value == "__Host-PandaSecurityHandoff" && cookie.Value.Length == 0 &&
                                cookie.Path.Value == "/" && cookie.Secure && cookie.HttpOnly &&
                                cookie.Expires <= DateTimeOffset.UtcNow));
                        return Task.CompletedTask;
                    });
                }
                if (migrationCheck is not null && host == "account.pandacloud.cc")
                {
                    var issuer = transport == authTransport;
                    context.Request.Headers.Cookie = string.Join("; ", context.Request.Headers.Cookie.ToString()
                        .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Where(pair => issuer
                            ? !pair.StartsWith("__Host-PandaAccount", StringComparison.Ordinal) &&
                              !pair.StartsWith("PandaAuth.Me", StringComparison.Ordinal) &&
                              !pair.StartsWith(".AspNetCore.Correlation", StringComparison.Ordinal) &&
                              !pair.StartsWith(".AspNetCore.OpenIdConnect", StringComparison.Ordinal)
                            : !pair.StartsWith("PandaAuth.Login", StringComparison.Ordinal) &&
                              !pair.StartsWith("PandaAuth.PublicLogin", StringComparison.Ordinal) &&
                              !pair.StartsWith("PandaAuth.MfaReconfiguration", StringComparison.Ordinal)));
                }
                await RelayAsync(context, transport, sameOrigin && host == loginHost);
                journey.Enqueue($"{context.Request.Method} {host}{context.Request.Path} {context.Response.StatusCode}");
            }
            catch (Exception exception)
            {
                journey.Enqueue($"{context.Request.Method} {context.Request.Path} relay {exception.GetType().Name} {exception.StackTrace}");
                throw;
            }
        });
        await gateway.StartAsync();
        var port = new Uri(gateway.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
        try { await RunBrowserAsync(port, Convert.ToBase64String(SHA256.HashData(key.ExportSubjectPublicKeyInfo())), unified, emailOnly, hostedSecurity, identityAdmin, organizations, personalFirst, oasisFirst, migration, cloud, made, devices, single, identityGrant, roleLoginAtIssuer, publicJourney); }
        catch
        {
            output.WriteLine(string.Join(Environment.NewLine, journey));
            throw;
        }
        await gateway.StopAsync();
        if (salesDecision)
        {
            await using var db = auth.Context();
            Assert.Single(await db.MfaChallenges.Where(row => row.SubjectId == OperatorSubject &&
                row.Purpose == HostedOperationProof.Purpose && row.ConsumedAt != null).ToListAsync());
        }
        if (publicJourney == "public-security-zh")
            Assert.Equal([true, true], returnReceipts); // Lost response, then a fresh handoff.
        if (publicJourney == "public-totp-password")
            Assert.Equal([AccountNotice.AuthenticatorChanged, AccountNotice.PasswordChanged], mail.AccountNotices);
        if (publicJourney is "public-credentials" or "public-rotation" or "public-rotation-lost")
            Assert.Equal([AccountNotice.PasswordChanged], mail.AccountNotices);
        if (publicJourney is "public-security" or "public-security-zh")
            Assert.Equal([AccountNotice.AuthenticatorChanged, AccountNotice.RecoveryCodesGenerated], mail.AccountNotices);
        if (devices && publicJourney is null)
            Assert.Equal([AccountNotice.OtherDevicesSignedOut], mail.AccountNotices);
        if (personalFirst)
        {
            Assert.Equal(5, callbackSizes.Count);
            output.WriteLine($"Web callbacks: {callbackSizes.Count}, max Cookie characters: {callbackSizes.Max(x => x.Cookies)}, max request target characters: {callbackSizes.Max(x => x.RequestTarget)}");
        }
#if ORGANIZATION_JOINT
        bridge?.Verify();
        if (oasis is not null) await OrganizationBridge.VerifySharedIdentityAsync(oasis);
#endif
        if (identityAdmin)
        {
            await using var db = auth.Context();
            if (single)
            {
                var rows = await db.ApplicationGrants.ToListAsync();
                if (migrationCheck is not null)
                {
                    Assert.Equal(1, await db.SecurityEvents.CountAsync(e => e.EventType == "admin.hosted_action_confirmed"));
                    Assert.Contains($"login cookie {publicJourney != "missing-login"} valid {publicJourney is not ("missing-login" or "revoked")}", journey);
                    Assert.Contains($"shell cookie {publicJourney != "missing-shell"}", journey);
                    if (publicJourney is "late-logout" or "after-save") Assert.Contains("revocation committed", journey);
                    const string submit = "POST account.pandacloud.cc/admin/api/identity/actions/complete ";
                    var result = Assert.Single(journey, line => line.StartsWith(submit, StringComparison.Ordinal));
                    const string redeem = "POST loopback:5200/admin-api/hosted-actions/redeem ";
                    var redeemed = journey.Where(line => line.StartsWith(redeem, StringComparison.Ordinal))
                        .Select(line => line.Substring(redeem.Length, 3)).ToArray();
                    var audit = await db.SecurityEvents.Where(e =>
                        e.EventType == "application.granted" || e.EventType == "application.migration.completed").ToListAsync();
                    output.WriteLine($"case={publicJourney} complete={result[submit.Length..]} redeem={string.Join(",", redeemed)} " +
                        $"grants={rows.Count} audit={audit.Count} requests={audit.Select(e => e.CorrelationId).Distinct().Count()}");
                    if (publicJourney != "original")
                    {
                        Assert.Contains(result[submit.Length..], new[] { "401", "403", "409" });
                        if (publicJourney is "withdrawn" or "late-logout" or "after-save")
                            Assert.Equal(["409"], redeemed);
                        else Assert.Empty(redeemed);
                        Assert.Empty(rows);
                        Assert.Empty(audit);
                        return;
                    }
                    Assert.Equal(submit + "200", result);
                    Assert.Equal(["200"], redeemed);
                    Assert.Single(audit.Select(e => e.CorrelationId).Distinct());
                    Assert.Equal(3, audit.Count);
                    Assert.All(audit, e => Assert.Equal(OperatorSubject, e.ActorUserId));
                    Assert.Equal(new[] { ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin },
                        rows.Select(row => row.ApplicationKey).Order(StringComparer.Ordinal));
                }
                Assert.Equal(2, rows.Count);
                Assert.All(rows, row => Assert.True(row.UserId == OperatorSubject && row.Enabled && row.Version == 1));
                Assert.Equal(1, await db.SecurityEvents.CountAsync(e =>
                    e.EventType == "application.migration.completed" && e.ActorUserId == OperatorSubject));
                return;
            }
            if (withdrawn is not null)
            {
                var rows = await db.ApplicationGrants.ToListAsync();
                Assert.Equal(2, rows.Count);
                Assert.All(rows, row => Assert.True(row.UserId == OperatorSubject && row.Enabled &&
                    row.Version == (row.ApplicationKey == withdrawn ? 3 : 1)));
                Assert.False(await db.UserRoles.AnyAsync(row => row.UserId == roleTarget));
                return;
            }
            if (publicJourney == "pending-user")
            {
                var created = await db.Users.SingleAsync(u => u.Email == "new-user@example.test");
                Assert.False(await db.Users.AnyAsync(u => u.Email == "expired-session@example.test"));
                Assert.True(created.EmailActivationPending && !created.EmailConfirmed);
                Assert.Equal(AccountAudience.Public, created.Audience);
                Assert.False(await db.UserRoles.AnyAsync(r => r.UserId == created.Id));
                Assert.False(await db.ApplicationGrants.AnyAsync(g => g.UserId == created.Id));
                Assert.True(await db.SecurityEvents.AnyAsync(e => e.EventType == "user.created" && e.ActorUserId == OperatorSubject));
                return;
            }
            if (roleLoginAtIssuer is { } issuerSession)
            {
                var deferred = publicJourney == "roles-defer";
                if (deferred)
                {
                    Assert.Equal(2, journey.Count(row => row.StartsWith("POST loopback:5200/admin-api/hosted-actions/roles/preview 200 ", StringComparison.Ordinal)));
                    Assert.Single(journey, row => row.StartsWith("POST loopback:5200/admin-api/hosted-actions 200 ", StringComparison.Ordinal));
                    Assert.Equal(1, await db.MfaChallenges.CountAsync(row => row.Purpose == "admin.hosted.prepared" && row.ConsumedAt == null));
                    Assert.False(await db.SecurityEvents.AnyAsync(e => e.EventType == "admin.hosted_action_confirmed"));
                }
                var changes = issuerSession || (inline && !deferred) ? 2 : 0;
                Assert.Equal(changes, await db.AdminAuditLogs.CountAsync(row =>
                    row.TargetId == roleTarget && row.Action == AdminAuditAction.UserUpdateRoles));
                Assert.Equal(changes, await db.SecurityEvents.CountAsync(e => e.ActorUserId == OperatorSubject &&
                    e.UserId == roleTarget && e.EventType == "user.roles_changed"));
                if (selfCloud) Assert.Equal(new[] { "admin" }, await (from ur in db.UserRoles join r in db.Roles on ur.RoleId equals r.Id where ur.UserId == roleTarget select r.Name).ToArrayAsync());
                else Assert.False(await db.UserRoles.AnyAsync(row => row.UserId == roleTarget));
                var only = Assert.Single(await db.ApplicationGrants.ToListAsync());
                Assert.Equal(OperatorSubject, only.UserId);
                Assert.Equal(ApplicationGrant.IdentityAdmin, only.ApplicationKey);
                Assert.True(only.Enabled && only.Version == 1);
                if (!issuerSession && (!inline || deferred))
                    Assert.Contains("GET auth.pandacloud.cc/account/security/admin-action/details 401", journey);
                return;
            }
            if (independent || migration)
            {
                if (migration) Assert.Equal(1, await db.ApplicationGrants.CountAsync());
                var expectedApplication = identityGrant ? ApplicationGrant.IdentityAdmin :
                    made ? ApplicationGrant.PandaMadeAdmin : cloud ? ApplicationGrant.CloudConsole : ApplicationGrant.AccountAdmin;
                var granted = await db.ApplicationGrants.SingleAsync(g => g.UserId == roleTarget);
                Assert.Equal(expectedApplication, granted.ApplicationKey);
                var revoked = personalFirst || identityGrant;
                Assert.Equal(!revoked, granted.Enabled);
                Assert.Equal(revoked ? 2 : 1, granted.Version);
                if (identityGrant)
                {
                    Assert.False(await db.UserRoles.AnyAsync(r => r.UserId == roleTarget));
                    Assert.False(await db.SecurityEvents.AnyAsync(e => e.UserId == roleTarget && e.EventType == "user.roles_changed"));
                }
                if (revoked)
                {
                    Assert.Equal(OperatorSubject, granted.RevokedBy);
                    Assert.Equal(1, await db.SecurityEvents.CountAsync(e => e.UserId == roleTarget &&
                        e.ActorUserId == OperatorSubject && e.TargetId == expectedApplication && e.EventType == "application.revoked"));
                }
                Assert.Equal(OperatorSubject, granted.GrantedBy);
                Assert.Equal(1, await db.SecurityEvents.CountAsync(e => e.UserId == roleTarget &&
                    e.ActorUserId == OperatorSubject && e.TargetId == expectedApplication && e.EventType == "application.granted"));
                Assert.False(await db.ApplicationGrants.AnyAsync(g => g.UserId == OperatorSubject &&
                    g.ApplicationKey == ApplicationGrant.AccountAdmin));
                return;
            }
            Assert.Equal(1, await db.AdminAuditLogs.CountAsync(row => row.TargetId == roleTarget && row.Action == AdminAuditAction.UserUpdateRoles));
        }
    }

    private static async Task RegisterIdentityAdminCallbackAsync(SecurityProtocolFixture auth)
    {
        using (var scope = auth.Host.Services.CreateScope())
        {
            var seed = scope.ServiceProvider.GetRequiredService<IOptions<AuthOptions>>().Value.Seed;
            seed.Enabled = true;
            seed.Me.Enabled = false;
            seed.AdminWeb.Enabled = true;
            seed.AdminWeb.ClientSecret = SecurityProtocolFixture.Secret;
            seed.AdminWeb.RedirectUris = [Issuer + "admin/callback/login/pandaauth"];
            seed.AdminWeb.PostLogoutRedirectUris = [Issuer + "admin/callback/logout/pandaauth"];
            await DbSeeder.SeedAsync(scope.ServiceProvider);
            seed.Enabled = false;
        }

        const string prefix = "Auth:AccountIdentityCallbackRegistration:";
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = Issuer,
            ["ConnectionStrings:Migration"] = auth.ConnectionString,
            [prefix + "Database"] = new NpgsqlConnectionStringBuilder(auth.ConnectionString).Database,
            [prefix + "Enabled"] = "true",
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        using var receipt = new StringWriter();
        var status = await AccountIdentityCallbackRegistrationCommand.RunAsync(
            [AccountIdentityCallbackRegistrationCommand.AddArgument], settings, environment, receipt);
        Assert.True(status == 0, receipt.ToString());
    }

    private static async Task RegisterClientAsync(SecurityProtocolFixture auth)
    {
        using var scope = auth.Host.Services.CreateScope();
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { ProfileScopes.Resource } });
        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaAuthSessionApi.Scope, Resources = { PandaAuthSessionApi.Audience },
        });

        const string prefix = "Auth:PublicWebClientRegistration:";
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = Issuer,
            ["ConnectionStrings:Migration"] = auth.ConnectionString,
            [prefix + "Enabled"] = "true",
            [prefix + "AllowAccountCenterRegistration"] = "true",
            [prefix + "Database"] = new NpgsqlConnectionStringBuilder(auth.ConnectionString).Database,
            [prefix + "Kind"] = "account-center",
            [prefix + "ClientId"] = Client,
            [prefix + "ClientSecret"] = SecurityProtocolFixture.Secret,
            [prefix + "SessionStateClientSecret"] = SessionSecret,
            [prefix + "RedirectUri"] = AccountOrigin + "me/callback/login/pandaauth",
            [prefix + "PostLogoutRedirectUri"] = AccountOrigin + "me/callback/logout/pandaauth",
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development, DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        var status = await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], settings, environment, output);
        Assert.True(status == 0, output.ToString());

        settings[prefix + "Kind"] = "account-admin";
        settings[prefix + "AllowAccountCenterRegistration"] = "false";
        settings[prefix + "ClientId"] = OperatorClient;
        settings[prefix + "RedirectUri"] = AccountOrigin + "admin/callback/pandaauth";
        settings[prefix + "PostLogoutRedirectUri"] = AccountOrigin + "admin/callback/logout/pandaauth";
        var adminStatus = await PublicWebClientRegistrationCommand.RunAsync(
            [PublicWebClientRegistrationCommand.Argument], settings, environment, output);
        Assert.True(adminStatus == 0, output.ToString());
    }

    private static DefaultHttpContext CookieRequest(IServiceScope scope, IRequestCookieCollection cookies, string name)
    {
        var local = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        local.Request.Scheme = "https";
        local.Request.Host = new HostString("account.pandacloud.cc");
        if (cookies[name] is { } value) local.Request.Headers.Cookie = name + "=" + value;
        return local;
    }

    private static async Task ChangeBrowserSessionAsync(HttpContext context, IRequestCookieCollection cookies, IServiceProvider auth,
        IServiceProvider admin, string scenario)
    {
        const string shell = "__Host-PandaAccountAdmin";
        if (scenario is "missing-shell" or "missing-login")
        {
            context.Response.Cookies.Delete(scenario == "missing-shell" ? shell : LoginSessionService.Scheme,
                new CookieOptions { Secure = true, Path = "/" });
            return;
        }
        if (scenario == "new-shell")
        {
            await using var read = admin.CreateAsyncScope();
            var current = await CookieRequest(read, cookies, shell).AuthenticateAsync("PandaAccountAdmin");
            Assert.True(current.Succeeded);
            current.Properties!.Items["panda-account-admin.session-instance"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            await using var write = admin.CreateAsyncScope();
            var next = new DefaultHttpContext { RequestServices = write.ServiceProvider };
            next.Request.Scheme = "https";
            next.Request.Host = context.Request.Host;
            await next.SignInAsync("PandaAccountAdmin", current.Principal!, current.Properties);
            context.Response.Headers.Append("Set-Cookie", next.Response.Headers.SetCookie);
        }
        if (scenario is "new-login" or "revoked")
        {
            await using var scope = auth.CreateAsyncScope();
            var local = CookieRequest(scope, cookies, LoginSessionService.Scheme);
            var sessions = local.RequestServices.GetRequiredService<LoginSessionService>();
            if (scenario == "revoked")
            {
                // Keep the original cookie in the browser to exercise server-side invalidation.
                await sessions.SignOutAsync(local);
                return;
            }
            var user = await local.RequestServices.GetRequiredService<UserService>().FindByIdAsync(OperatorSubject);
            await sessions.SignInAsync(local, user!, false, emailLogin: true);
            context.Response.Headers.Append("Set-Cookie", local.Response.Headers.SetCookie);
        }
    }

    private static async Task RelayAsync(HttpContext context, HttpMessageInvoker transport, bool accountLogin = false)
    {
        var inbound = context.Request;
        using var request = new HttpRequestMessage(new HttpMethod(inbound.Method),
            new Uri($"https://{inbound.Host.Host}{inbound.Path}{inbound.QueryString}"));
        if (inbound.ContentLength > 0 || inbound.Headers.ContainsKey("Transfer-Encoding"))
            request.Content = new StreamContent(inbound.Body);
        foreach (var (name, value) in inbound.Headers)
        {
            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) continue;
            if (!request.Headers.TryAddWithoutValidation(name, value.ToArray()))
                request.Content?.Headers.TryAddWithoutValidation(name, value.ToArray());
        }
        using var response = await transport.SendAsync(request, context.RequestAborted);
        context.Response.StatusCode = (int)response.StatusCode;
        foreach (var (name, value) in response.Headers.Concat(response.Content.Headers))
        {
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
            context.Response.Headers[name] = value.ToArray();
        }
        if (accountLogin && response.Headers.Location is { IsAbsoluteUri: true } redirect &&
            redirect.GetLeftPart(UriPartial.Authority) == Issuer.TrimEnd('/') &&
            redirect.AbsolutePath is "/connect/authorize" or "/connect/logout")
            context.Response.Headers.Location = redirect.PathAndQuery;
        // Mirror the Account login upstream's Location rewrite without decoding OIDC state.
        if (accountLogin && response.Headers.Location is { } location)
        {
            var local = new Uri(new Uri(AccountOrigin), location);
            if (local.GetLeftPart(UriPartial.Authority) == AccountOrigin.TrimEnd('/') && local.AbsolutePath == "/account/login")
                context.Response.Headers.Location = "/login" + local.Query;
            if (local.GetLeftPart(UriPartial.Authority) == AccountOrigin.TrimEnd('/') && local.AbsolutePath == "/account/public/login")
                context.Response.Headers.Location = "/login?flow=public" + (local.Query.Length > 1 ? "&" + local.Query[1..] : "");
        }
        await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
    }

    private static async Task RunBrowserAsync(int port, string certificatePin, bool unified, bool emailOnly, bool hostedSecurity, bool identityAdmin, bool organizations, bool personalFirst, bool? oasisFirst, bool migration, bool cloud, bool made, bool devices, bool single, bool identityGrant, bool? roleLoginAtIssuer, string? publicJourney)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(Required("PANDA_ACCOUNT_TEST_NODE"))
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
                Environment = { ["M2_BROWSER_CASE"] = single ? publicJourney : null },
                ArgumentList =
                {
                    Path.Combine(AppContext.BaseDirectory, "Fixtures/PandaAccount/browser.mjs"),
                    port.ToString(System.Globalization.CultureInfo.InvariantCulture), certificatePin,
                    unified ? OperatorSubject : string.Empty,
                    emailOnly ? "email" : "legacy",
                    devices ? publicJourney ?? "devices" : oasisFirst.HasValue ? publicJourney ?? (oasisFirst.Value ? "oasis-first" : "account-oasis") :
                    publicJourney is "self-cloud" or "pending-user" or "orders-identity" or "orders-business" or "dual-identity" or "dual-business" or "roles-inline" or "roles-expired" or "roles-defer" ? publicJourney :
                    roleLoginAtIssuer.HasValue ? (roleLoginAtIssuer.Value ? "roles-issuer" : "roles-account") :
                    identityGrant ? "identity-grant" : single ? "single-admin" : migration ? "grant-migration" : made ? "made-grant" : cloud ? "cloud-grant" : personalFirst ? "personal-first" : organizations ? "organizations" : identityAdmin ? "identity-admin" : publicJourney ?? (hostedSecurity ? "hosted-security" : string.Empty),
                },
            },
        };
        Assert.True(process.Start());
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        var hasProductSteps = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_ACCOUNT_TEST_STATUS_CONTROL"));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(identityAdmin || organizations ? 240 : hasProductSteps ? 180 : 100));
        try { await process.WaitForExitAsync(timeout.Token); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        Assert.True(process.ExitCode == 0, await output + await errors);
    }

    private static string Required(string name) => Environment.GetEnvironmentVariable(name) ??
        throw new InvalidOperationException("Set the isolated verification input " + name);

    private sealed class FixtureDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("account-admin-joint-");
        internal string Path => directory.FullName;
        public void Dispose() => directory.Delete(recursive: true);
    }

    private sealed class RouteAuthBackchannel(HttpMessageInvoker auth, Uri billing, bool accountWeb = false,
        Func<HttpMessageInvoker?>? cleanup = null, bool provisioningRead = false) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is { } uri)
            {
                if (uri.IsLoopback && uri.Port == 5213 && cleanup is not null)
                {
                    if (request.Method == HttpMethod.Post && uri.AbsoluteUri.StartsWith(
                        "http://127.0.0.1:5213/internal/identity/shell-revocations/", StringComparison.Ordinal)
                        && cleanup() is { } workspace)
                        return workspace.SendAsync(request, cancellationToken);
                    throw new InvalidOperationException("Unexpected identity cleanup route.");
                }
                // Standalone Me uses the local Auth listener only for session operations.
                // Never send these requests to a real listener on the developer host.
                if (accountWeb && uri.AbsolutePath is PandaAuthSessionApi.Check or PandaAuthSessionApi.Revoke
                    or PandaAuthSessionApi.SsoCheck or PandaAuthSessionApi.SsoRevoke
                    or PandaAuthSessionApi.SsoList or PandaAuthSessionApi.SsoRevokeOthers)
                {
                    if (request.Method == HttpMethod.Post && uri.AbsoluteUri == "http://127.0.0.1:5200" + uri.AbsolutePath)
                        return auth.SendAsync(request, cancellationToken);
                    throw new InvalidOperationException("Unexpected standalone Account session route.");
                }
                if (uri.Scheme == "https" && uri.Host == "auth.pandacloud.cc" && uri.IsDefaultPort)
                    return auth.SendAsync(request, cancellationToken);
                if (uri.IsLoopback && uri.Port == billing.Port)
                {
                    if (!provisioningRead) return base.SendAsync(request, cancellationToken);
                    if (request.Method == HttpMethod.Get &&
                        request.Headers.TryGetValues("X-Account-Operator", out var actors) &&
                        actors.SequenceEqual(new[] { OperatorSubject }) &&
                        (uri.AbsolutePath.StartsWith("/v1/operations/organizations", StringComparison.Ordinal) ||
                         uri.AbsolutePath.StartsWith("/v1/operations/provisioning/", StringComparison.Ordinal)))
                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json"),
                        });
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
                }
            }
            throw new InvalidOperationException("Browser joint fixture refused a non-fixture destination.");
        }
    }

    private sealed class RejectedSession
    {
        private string? current;
        private string? rejected;

        internal void RejectCurrent() => rejected = current ?? throw new InvalidOperationException("No workspace session");
        internal bool Denies(string? token)
        {
            current = token;
            return token is not null && token == rejected;
        }
    }

    private sealed class IdentityBackchannel(HttpMessageInvoker auth, HttpMessageInvoker admin, ConcurrentQueue<string> journey,
        RejectedSession rejectedSession, AsyncLocal<Func<HostedAdminRedemption, bool>?>? migrationCheck)
        : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is not { IsLoopback: true } uri)
                throw new InvalidOperationException("Unexpected identity fixture origin.");
            if (uri.Port == 5200 && uri.AbsolutePath == PandaAuthAdminApi.Session &&
                rejectedSession.Denies(request.Headers.Authorization?.Parameter))
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            if (migrationCheck is not null && uri.Port == 5200 && uri.AbsolutePath == "/admin-api/hosted-actions/redeem")
            {
                await request.Content!.LoadIntoBufferAsync(20000, cancellationToken);
                var input = await request.Content.ReadFromJsonAsync<HostedAdminRedemption>(cancellationToken);
                if (input is null || migrationCheck.Value?.Invoke(input) != true)
                    return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }
            var backend = uri.Port switch
            {
                5200 => auth,
                5212 => admin,
                _ => throw new InvalidOperationException("Unexpected identity fixture port."),
            };
            var started = Stopwatch.GetTimestamp();
            var response = await backend.SendAsync(request, cancellationToken);
            journey.Enqueue($"{request.Method} loopback:{uri.Port}{uri.AbsolutePath} {(int)response.StatusCode} ({Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0} ms)");
            return response;
        }
    }

    private sealed class LoopbackPeer : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, downstream) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Loopback;
                return downstream(context);
            });
            next(app);
        };
    }

    private sealed class FixtureClock : TimeProvider
    {
        private int offset;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddSeconds(Volatile.Read(ref offset));
        internal void Advance() => Interlocked.Add(ref offset, 60);
    }
}

internal sealed class SalesNominationBrowserFactAttribute : FactAttribute
{
    public SalesNominationBrowserFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")) ||
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PANDA_ACCOUNT_TEST_SALES_REGISTRY_ORIGIN")))
            Skip = "Requires an isolated PostgreSQL database and the Account Sales nomination fixture.";
    }
}
