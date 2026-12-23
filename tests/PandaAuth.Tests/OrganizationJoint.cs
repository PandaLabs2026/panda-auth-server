extern alias OasisHost;
extern alias OasisFixtures;

using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using oasis.api;
using oasis.application;
using oasis.domain;
using Npgsql;
using OpenIddict.Client;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed partial class PandaAccountBrowserJointTests
{
    private sealed class SessionDatabase(string connectionString) : IAsyncDisposable
    {
        private const string Prefix = "panda_oasis_session_test_";
        internal string ConnectionString { get; } = connectionString;

        internal static async Task<SessionDatabase> CreateAsync()
        {
            var endpoint = new NpgsqlConnectionStringBuilder(Required("PANDA_AUTH_TEST_POSTGRES"));
            PostgresTestBoundary.ValidateEndpoint(endpoint, PostgresTestBoundary.SharedMode);
            if (endpoint.Database != "postgres")
                throw new InvalidOperationException("Disposable test admin database required.");
            var name = Prefix + Guid.NewGuid().ToString("N");
            await using var admin = new NpgsqlConnection(endpoint.ConnectionString);
            await admin.OpenAsync();
            await using var create = new NpgsqlCommand($"CREATE DATABASE {name}", admin);
            await create.ExecuteNonQueryAsync();
            endpoint.Database = name;
            endpoint.Pooling = false;
            return new SessionDatabase(endpoint.ConnectionString);
        }

        internal async Task VerifySchemaAsync()
        {
            await using var connection = new NpgsqlConnection(ConnectionString);
            await connection.OpenAsync();
            await using var schema = new NpgsqlCommand("SELECT max(version) FROM schema_version", connection);
            Assert.True(await schema.ExecuteScalarAsync() is int and > 0, "Missing Oasis PostgreSQL schema");
        }

        public async ValueTask DisposeAsync() =>
            await PostgresTestBoundary.DropOwnedDatabaseAsync(ConnectionString, Prefix);
    }

    [PostgresTheory]
    [InlineData(true)]
    [InlineData(false)]
    public Task SharedOasisAndAccountRevokeTheSameBrowserSession(bool oasisFirst) =>
        RunJointAsync(unified: true, emailOnly: true, oasisFirst: oasisFirst);

    [PostgresFact]
    public async Task Platform_opens_organizations_with_shared_administrator_from_Account_Admin()
    {
        using var cluster = new FixtureDirectory();
        var bin = Required("JOINT_PG_BIN");
        async Task PgAsync(string name, params string[] args)
        {
            var info = new ProcessStartInfo(Path.Combine(bin, name)) { UseShellExecute = false };
            foreach (var arg in args) info.ArgumentList.Add(arg);
            using var pg = Process.Start(info)!;
            await pg.WaitForExitAsync();
            Assert.Equal(0, pg.ExitCode);
        }
        var data = Path.Combine(cluster.Path, "data");
        await PgAsync("initdb", "-D", data, "--no-locale", "-E", "UTF8", "-A", "trust");
        // No TCP listener. The socket is inside a new owner-only directory.
        await File.AppendAllTextAsync(Path.Combine(data, "postgresql.conf"),
            $"\nlisten_addresses=''\nunix_socket_directories='{cluster.Path.Replace("'", "''")}'\njit=off\n");
        await PgAsync("pg_ctl", "-D", data, "-l", Path.Combine(cluster.Path, "pg.log"), "-w", "start");
        try { await RunJointAsync(true, false, organizations: true, productSocket: cluster.Path); }
        finally { await PgAsync("pg_ctl", "-D", data, "-m", "fast", "-w", "stop"); }
    }

    private sealed class OrganizationBridge : OasisFixtures::oasis.tests.TestFixtureBase, IAsyncDisposable
    {
        private readonly WebApplication gateway;
        private readonly WebApplicationFactory<OasisHost::Program> oasis;
        private readonly NpgsqlConnection database;
        private readonly HttpMessageInvoker product;
        private bool observedRollback;
        private OrganizationBridge(WebApplication app, WebApplicationFactory<OasisHost::Program> server,
            NpgsqlConnection db)
        {
            gateway = app;
            oasis = server;
            database = db;
            product = new HttpMessageInvoker(oasis.Server.CreateHandler());
        }

        private sealed class LoseFirstLogoutResponse : DelegatingHandler
        {
            private int acknowledgements;

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                var response = await base.SendAsync(request, ct);
                if (request.Method == HttpMethod.Post && request.RequestUri?.AbsolutePath == "/connect/logout" &&
                    response.Headers.Contains("X-Panda-Sso-Revoked") && Interlocked.Increment(ref acknowledgements) == 1)
                {
                    response.Dispose();
                    throw new HttpRequestException("Lost first logout acknowledgement after issuer commit");
                }
                return response;
            }
        }

        internal static async Task VerifySharedIdentityAsync(WebApplicationFactory<OasisHost::Program> server)
        {
            using var scope = server.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<IUserRepository>();
            var user = await users.GetByExternalIdentityAsync(new global::oasis.application.Identity.ExternalIdentityKey(Issuer, OperatorSubject));
            Assert.NotNull(user);
            Assert.Equal(OperatorSubject, user.ProviderSubject);
            Assert.Equal(Issuer, user.ProviderIssuer);
        }

        internal static async Task<WebApplicationFactory<OasisHost::Program>> SharedHostAsync(
            SecurityProtocolFixture auth, HttpMessageInvoker transport, Uri billing, string database)
        {
            const string origin = "https://oasis.pandacloud.cc";
            const string client = "oasis-shared-web";
            await auth.RegisterClientAsync(client, callbackUri: new Uri(origin + "/signin-oidc"),
                publicClient: true, logoutUri: new Uri(origin + "/"));
            var settings = new Dictionary<string, string?>
            {
                ["Oasis:Persistence:Provider"] = "Npgsql",
                ["Oasis:Persistence:Npgsql:ConnectionString"] = database,
                ["OASIS_DEPLOYMENT_MODE"] = "Multi",
                ["Oasis:Auth:Oidc:Issuer"] = Issuer,
                ["Oasis:Auth:Oidc:ClientId"] = client,
                ["Oasis:Auth:Oidc:ClientSecret"] = SecurityProtocolFixture.Secret,
                ["Oasis:IdentityBinding:SharedOrganizations"] = "true",
                ["Oasis:IdentityBinding:AccountSsoEnabled"] = "true",
                ["Oasis:IdentityBinding:AccountProfileEnabled"] = "true",
                ["Oasis:IdentityBinding:Issuer"] = Issuer,
                ["Oasis:IdentityBinding:PublicOrigin"] = origin,
            };
            return CreateFactory(configureAppConfig: config =>
            {
                foreach (var setting in settings) config[setting.Key] = setting.Value;
            }, configureServices: services =>
            {
                services.AddOasisOidcAuth(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
                // The HTTP-only test factory disables Secure, so Chromium rejects the __Host- cookie.
                services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
                    OasisCookieAuthentication.Scheme, options => options.Cookie.SecurePolicy = CookieSecurePolicy.Always);
                services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(options =>
                    options.HttpMessageHandlerBuilderActions.Add(http =>
                    {
                        if (http.Name == "OasisAccountLogout") http.AdditionalHandlers.Add(new LoseFirstLogoutResponse());
                        http.AdditionalHandlers.Add(new RouteAuthBackchannel(transport, billing));
                    }));
            });
        }

        internal static async Task<OrganizationBridge> StartAsync(SecurityProtocolFixture auth, HttpMessageInvoker transport, string socket)
        {
            await auth.RegisterClientAsync("oasis-shared-web", publicClient: true);
            await auth.EnableTotpAsync();
            using var setup = auth.Host.Services.CreateScope();
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(new PandaUser { UserName = "alpha", Email = "alpha@example.test",
                EmailConfirmed = true, Audience = AccountAudience.Public }, auth.AdminPassword)).Succeeded);
            var connection = new NpgsqlConnectionStringBuilder { Host = socket, Database = "postgres", Pooling = false }.ConnectionString;
            var settings = new Dictionary<string, string?>
            {
                ["Oasis:Persistence:Provider"] = "Npgsql", ["Oasis:Persistence:Npgsql:ConnectionString"] = connection,
                ["OASIS_DEPLOYMENT_MODE"] = "Multi", ["Oasis:Auth:Oidc:Issuer"] = Issuer,
                ["Oasis:Auth:Oidc:ClientId"] = "oasis-shared-web", ["Oasis:Auth:Oidc:ClientSecret"] = SecurityProtocolFixture.Secret,
                ["Oasis:IdentityBinding:SharedOrganizations"] = "true", ["Oasis:IdentityBinding:Issuer"] = Issuer,
                ["Oasis:IdentityBinding:PublicOrigin"] = "https://oasis.pandacloud.cc",
                ["Oasis:Provisioning:ServiceToken"] = Required("JOINT_PRODUCT"),
                ["Oasis:Provisioning:DirectoryToken"] = Required("JOINT_TARGET"),
                ["Oasis:Provisioning:DirectoryOrigin"] = Required("JOINT_RESOLVE"),
                ["Oasis:Provisioning:DirectoryClientPem"] = Required("JOINT_CLIENT_PEM"),
                ["Oasis:Provisioning:DirectoryServerCa"] = Required("JOINT_SERVER_CA"),
            };
            var server = CreateFactory(configureAppConfig: config =>
            {
                foreach (var setting in settings) config[setting.Key] = setting.Value;
            }, configureServices: services =>
            {
                services.AddOasisOidcAuth(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
                services.Configure<OpenIddictClientOptions>(options => options.Registrations.Single().Configuration =
                    new OpenIddictConfiguration { Issuer = new Uri(Issuer), UserInfoEndpoint = new Uri(Issuer + "connect/userinfo") });
            });
            using var scope = server.Services.CreateScope();
            var db = new NpgsqlConnection(connection);
            await db.OpenAsync();
            using var reader = new StreamReader(typeof(OasisFixtures::oasis.tests.TestFixtureBase).Assembly.GetManifestResourceStream("shared-opening.sql")!);
            var script = await reader.ReadToEndAsync();
            using var install = db.CreateCommand();
            install.CommandText = script[script.IndexOf("CREATE TABLE", StringComparison.Ordinal)..script.IndexOf("REVOKE ALL", StringComparison.Ordinal)];
            await install.ExecuteNonQueryAsync();
            await scope.ServiceProvider.GetRequiredService<IApplicationRepository>().AddAsync(
                new Application(Guid.NewGuid(), "Sales", "sales", builtInAppKey: BuiltInAppKeys.SalesWorkbench, isBuiltIn: true));
            // Sequence advancement survives rollback. Fail exactly once at the final insert,
            // after proving that the transaction already contains the first membership.
            install.CommandText = """
                CREATE SEQUENCE activation_attempt;
                CREATE FUNCTION fail_activation_once() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF EXISTS (SELECT FROM tenantmember WHERE tenant_id = NEW.tenant_id)
                       AND EXISTS (SELECT FROM organization_opening WHERE tenant_id = NEW.tenant_id)
                       AND nextval('activation_attempt') = 1 THEN
                        RAISE EXCEPTION 'simulated activation failure';
                    END IF;
                    RETURN NEW;
                END $$;
                CREATE TRIGGER activation_failure BEFORE INSERT ON tenant_app_enablement
                    FOR EACH ROW EXECUTE FUNCTION fail_activation_once();
                """;
            await install.ExecuteNonQueryAsync();
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, int.Parse(Required("JOINT_PORT"))));
            var result = new OrganizationBridge(builder.Build(), server, db);
            result.gateway.Run(async ctx =>
            {
                bool directory = ctx.Request.Path == "/internal/v1/provisioning/resolve";
                if (!directory && !ctx.Request.Path.StartsWithSegments("/v1/provisioning")) { ctx.Response.StatusCode = 404; return; }
                var expected = directory ? "auth.pandacloud.cc" : "oasis.pandacloud.cc";
                if (ctx.Request.Host.Value != expected || ctx.Request.Headers["X-Forwarded-Proto"] != "https" ||
                    ctx.Request.Headers["X-Forwarded-Host"] != expected)
                {
                    ctx.Response.StatusCode = 421;
                    return;
                }
                if (!result.observedRollback && ctx.Request.Path.StartsWithSegments("/v1/provisioning/operations"))
                {
                    await using var check = db.CreateCommand();
                    check.CommandText = """
                        SELECT is_called AND last_value = 1 AND NOT EXISTS (SELECT FROM tenant)
                            AND NOT EXISTS (SELECT FROM tenantmember) AND NOT EXISTS (SELECT FROM organization_opening)
                            AND NOT EXISTS (SELECT FROM tenant_app_enablement) FROM activation_attempt
                        """;
                    result.observedRollback = await check.ExecuteScalarAsync(ctx.RequestAborted) is true;
                }
                await RelayAsync(ctx, directory ? transport : result.product);
            });
            // Resolve the real product endpoint before starting the timed browser journey.
            using var probe = new HttpRequestMessage(HttpMethod.Get, "https://oasis.pandacloud.cc/v1/provisioning/operations/" + Guid.NewGuid());
            probe.Headers.Authorization = new("Bearer", Required("JOINT_PRODUCT"));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
            using var response = await result.product.SendAsync(probe, timeout.Token);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            await result.gateway.StartAsync();
            return result;
        }

        internal void Verify()
        {
            Assert.True(observedRollback, "Expected an empty product store on the first reconciliation.");
            using var cmd = database.CreateCommand();
            cmd.CommandText = "SELECT count(DISTINCT tenant_id), count(DISTINCT administrator_id), count(DISTINCT organization_id), count(*) FROM organization_opening WHERE operator_subject = @actor";
            cmd.Parameters.AddWithValue("actor", OperatorSubject);
            using var rows = cmd.ExecuteReader();
            Assert.True(rows.Read());
            Assert.Equal(3L, rows.GetInt64(0));
            Assert.Equal(2L, rows.GetInt64(1));
            Assert.Equal(3L, rows.GetInt64(2));
            Assert.Equal(3L, rows.GetInt64(3));
            rows.Close();
            // The operator administers Bravo and Charlie, but only opened Alpha.
            cmd.CommandText = """
                SELECT t.name, m.roles, m.status, o.administrator_id = u.id, u.id::text
                FROM oasis_user u JOIN tenantmember m ON m.user_id = u.id
                JOIN tenant t ON t.id = m.tenant_id
                JOIN organization_opening o ON o.tenant_id = t.id
                WHERE u.provider_subject = @actor AND u.provider_issuer = @issuer
                ORDER BY t.name
                """;
            cmd.Parameters.AddWithValue("issuer", Issuer);
            using var memberships = cmd.ExecuteReader();
            string? administrator = null;
            foreach (var tenant in new[] { "Fixture bravo", "Fixture charlie" })
            {
                Assert.True(memberships.Read());
                Assert.Equal(tenant, memberships.GetString(0));
                Assert.Contains("tenantadmin", memberships.GetString(1));
                Assert.Equal("active", memberships.GetString(2));
                Assert.True(memberships.GetBoolean(3));
                administrator ??= memberships.GetString(4);
                Assert.Equal(administrator, memberships.GetString(4));
            }
            Assert.False(memberships.Read());
        }

        public async ValueTask DisposeAsync()
        {
            await gateway.DisposeAsync();
            product.Dispose();
            await oasis.DisposeAsync();
            await database.DisposeAsync();
        }
    }
}
