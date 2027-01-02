using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

// Real Program + OpenIddict + owned PostgreSQL, no fake authentication scheme.
internal sealed class SecurityProtocolFixture : IAsyncDisposable
{
    private const string Verifier = "security-review-code-verifier-012345678901234567890123456789";
    internal const string Secret = "synthetic-security-protocol-client-secret";
    private readonly string password = "Aa!9" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
    internal string ConnectionString { get; }
    internal Factory Host { get; }
    internal string UserId { get; private set; } = "";
    private byte[]? mfaSecret;

    private SecurityProtocolFixture(string connection, Action<IServiceCollection>? configure,
        IReadOnlyDictionary<string, string>? settings, string environmentName)
    {
        ConnectionString = connection;
        Host = new Factory(connection, configure, settings, environmentName);
    }

    private static NpgsqlConnectionStringBuilder SalesBrowserEndpoint()
    {
        if (!OperatingSystem.IsLinux() || Environment.GetEnvironmentVariable("OASIS_ACCOUNT_BROWSER_JOINT") != "1" ||
            Environment.GetEnvironmentVariable("OASIS_ACCOUNT_JOINT") == "1" || Environment.GetEnvironmentVariable("OASIS_PG_TESTS") != "1" ||
            Environment.GetEnvironmentVariable("OASIS_EDGE_BRIDGE") != "windows-dev-v1" ||
            Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_SHARED_POSTGRES") is not null ||
            Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES") is not null || PostgresTestBoundary.SharedMode)
            throw new InvalidOperationException("Requires the owned browser fixture");
        return new NpgsqlConnectionStringBuilder
        {
            Host = "127.0.0.1", Port = 43823, Database = "postgres", Username = "m5auth",
            SslMode = SslMode.Disable, Pooling = false, Timeout = 3
        };
    }

    internal static async Task<SecurityProtocolFixture> CreateAsync(Action<IServiceCollection>? configure = null,
        IReadOnlyDictionary<string, string>? settings = null, Action<Factory>? configureHost = null,
        string? userId = null, string environmentName = "Development", string? targetMigration = null,
        bool ownedSalesBrowser = false)
    {
        var builder = ownedSalesBrowser ? SalesBrowserEndpoint() :
            new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES"));
        PostgresTestBoundary.ValidateEndpoint(builder, PostgresTestBoundary.SharedMode);
        if (builder.Database != "postgres") throw new InvalidOperationException("Disposable test admin database required.");
        var database = "panda_protocol_test_" + Guid.NewGuid().ToString("N");
        await using (var connection = new NpgsqlConnection(builder.ConnectionString))
        {
            await connection.OpenAsync();
            if (ownedSalesBrowser)
            {
                await using var verify = new NpgsqlCommand("""
                    SELECT current_user = 'm5auth' AND current_setting('server_version_num')::int / 10000 = 19
                      AND rolcreatedb AND NOT (rolsuper OR rolcreaterole OR rolreplication OR rolbypassrls)
                      AND NOT has_database_privilege(current_user, 'panda_account', 'CONNECT')
                      AND NOT EXISTS (SELECT FROM pg_database WHERE datname LIKE 'oasis_test_%'
                                      AND has_database_privilege(current_user, oid, 'CONNECT'))
                    FROM pg_roles WHERE rolname = current_user
                    """, connection);
                if (await verify.ExecuteScalarAsync() is not true)
                    throw new InvalidOperationException("Unexpected browser fixture role or database privileges");
            }
            await using var command = new NpgsqlCommand($"CREATE DATABASE \"{database}\"", connection);
            await command.ExecuteNonQueryAsync();
        }
        builder.Database = database;
        var fixture = new SecurityProtocolFixture(builder.ConnectionString, configure, settings, environmentName);
        try
        {
            configureHost?.Invoke(fixture.Host);
            await using (var db = fixture.Context())
            {
                if (targetMigration is null)
                    await db.Database.MigrateAsync();
                else
                    await db.GetService<IMigrator>().MigrateAsync(targetMigration);
            }
            using var scope = fixture.Host.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            var roles = scope.ServiceProvider.GetRequiredService<RoleService>();
            Assert.True((await roles.CreateAsync(new PandaRole { Name = PandaAuthRoles.Admin })).Succeeded);
            var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "security-admin", Email = "security-admin@example.test", EmailConfirmed = true };
            if (userId is not null) user.Id = userId;
            Assert.True((await users.CreateAsync(user, fixture.password)).Succeeded);
            Assert.True((await users.AddToRoleAsync(user, PandaAuthRoles.Admin)).Succeeded);
            fixture.UserId = user.Id;
            return fixture;
        }
        catch { await fixture.DisposeAsync(); throw; }
    }

    internal async Task RegisterClientAsync(string clientId, string? scopeName = null, string? audience = null, Uri? callbackUri = null, bool publicClient = false, Uri? logoutUri = null)
    {
        using var scope = Host.Services.CreateScope();
        if (scopeName is not null)
        {
            var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            if (await scopes.FindByNameAsync(scopeName) is null)
            {
                var resource = new OpenIddictScopeDescriptor { Name = scopeName };
                if (audience is not null) resource.Resources.Add(audience);
                await scopes.CreateAsync(resource);
            }
        }
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId, ClientSecret = Secret, ClientType = ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
            RedirectUris = { callbackUri ?? new Uri("http://localhost/callback") },
            Permissions =
            {
                Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation, Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken, Permissions.ResponseTypes.Code,
                Permissions.Scopes.Profile, Permissions.Scopes.Email, Permissions.Scopes.Roles,
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        };
        if (logoutUri is not null)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
            descriptor.PostLogoutRedirectUris.Add(logoutUri);
        }
        if (scopeName is not null) descriptor.Permissions.Add(Permissions.Prefixes.Scope + scopeName);
        if (publicClient) descriptor.Properties[AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public");
        await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(descriptor);
    }

    internal HttpClient Browser() => Host.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false, HandleCookies = true,
    });

    internal string AdminPassword => password;

    internal async Task EnableTotpAsync(bool administrator = true, byte[]? fixtureSecret = null)
    {
        using var scope = Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var user = (await users.FindByIdAsync(UserId))!;
        if (!administrator) Assert.True((await users.RemoveFromRoleAsync(user, PandaAuthRoles.Admin)).Succeeded);
        user.TwoFactorEnabled = true;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        mfaSecret = fixtureSecret?.ToArray() ?? RandomNumberGenerator.GetBytes(20);
        var id = Guid.NewGuid();
        var secret = scope.ServiceProvider.GetRequiredService<TotpSecretProtector>().Protect(user.Id, id, mfaSecret);
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        db.TotpFactors.Add(new MfaTotpFactor
        {
            Id = id, UserId = user.Id, CreatedAt = DateTimeOffset.UtcNow, ConfirmedAt = DateTimeOffset.UtcNow,
            KeyVersion = secret.KeyVersion, Nonce = secret.Nonce, Ciphertext = secret.Ciphertext, Tag = secret.Tag,
        });
        await db.SaveChangesAsync();
    }

    internal async Task<JsonElement> IssueAsync(HttpClient browser, string clientId, string scopes = "openid roles offline_access",
        Func<Task>? beforeExchange = null, HttpStatusCode expected = HttpStatusCode.OK, Uri? callbackUri = null,
        string userName = "security-admin", bool silent = false, bool publicClient = false, HttpClient? tokenClient = null,
        bool requireFreshLogin = false, string nonce = "security-nonce")
    {
        // Preserve the registered native callback. AbsoluteUri appends a slash after the host.
        var redirectUri = clientId == "pandy-mobile" && callbackUri is not null
            ? callbackUri.OriginalString : callbackUri?.AbsoluteUri ?? "http://localhost/callback";
        var authorize = "/connect/authorize?client_id=" + Uri.EscapeDataString(clientId) +
            "&redirect_uri=" + Uri.EscapeDataString(redirectUri) + "&response_type=code&scope=" + Uri.EscapeDataString(scopes) +
            "&state=security-state&nonce=" + Uri.EscapeDataString(nonce) + "&code_challenge_method=S256&code_challenge=" +
            Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));
        Uri callback;
        if (silent)
        {
            using var redirected = await browser.GetAsync(authorize + "&prompt=none");
            Assert.Equal(HttpStatusCode.Redirect, redirected.StatusCode);
            callback = redirected.Headers.Location!;
        }
        else if (requireFreshLogin) callback = await CompleteAuthorizationAsync(browser, authorize + "&max_age=0", userName, followLoginReturn: true);
        else callback = await CompleteAuthorizationAsync(browser, authorize, userName);
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(callback.Query);
        Assert.True(query.ContainsKey("code"), "Authorization did not return a code.");
        if (beforeExchange is not null) await beforeExchange();
        var fields = new Dictionary<string, string>
        {
            ["client_id"] = clientId, ["grant_type"] = GrantTypes.AuthorizationCode,
            ["code"] = query["code"].ToString(), ["redirect_uri"] = redirectUri, ["code_verifier"] = Verifier,
        };
        if (!publicClient) fields["client_secret"] = Secret;
        using var exchange = new FormUrlEncodedContent(fields);
        using var response = await (tokenClient ?? browser).PostAsync("/connect/token", exchange);
        Assert.Equal(expected, response.StatusCode);
        using var result = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return result.RootElement.Clone();
    }

    internal async Task<Uri> CompleteAuthorizationAsync(HttpClient browser, string authorize, string userName = "security-admin",
        bool followLoginReturn = false)
    {
        using var challenge = await browser.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        using var page = await browser.GetAsync(new Uri(browser.BaseAddress!, challenge.Headers.Location!).PathAndQuery);
        var html = await page.Content.ReadAsStringAsync();
        var hidden = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(hidden.Success);
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(hidden.Groups[1].Value),
            ["UserName"] = userName, ["Password"] = password, ["ReturnUrl"] = authorize,
        };
        var continuation = Regex.Match(html, "name=\"Continuation\"[^>]*value=\"([^\"]+)\"");
        if (continuation.Success) fields["Continuation"] = WebUtility.HtmlDecode(continuation.Groups[1].Value);
        else if (followLoginReturn)
        {
            // Submit the server-rendered target. Reposting the original max_age=0 loops back to login.
            var target = Regex.Match(html, "name=\"ReturnUrl\"[^>]*value=\"([^\"]+)\"");
            Assert.True(target.Success);
            fields["ReturnUrl"] = WebUtility.HtmlDecode(target.Groups[1].Value);
        }
        using var form = new FormUrlEncodedContent(fields);
        var action = Regex.Match(html, """<form[^>]*action="(/account/(?:public/)?login(?:/email)?)"(?=[ >])""");
        Assert.True(action.Success, "Expected a local login form.");
        using var login = await browser.PostAsync(action.Groups[1].Value, form);
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        if (login.Headers.Location!.OriginalString.StartsWith("/account/mfa/challenge", StringComparison.Ordinal))
        {
            Assert.NotNull(mfaSecret);
            using var challengePage = await browser.GetAsync(login.Headers.Location);
            var csrf = Regex.Match(await challengePage.Content.ReadAsStringAsync(), "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
            Assert.True(csrf.Success);
            // 同一 30 秒时间步内的重复登录会被 TOTP 防重放拒绝（LastAcceptedTimeStep）；
            // 协议测试多次签发属测试编排而非重放，提交前重置时间步标记。
            using (var reset = Host.Services.CreateScope())
            {
                var db = reset.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
                var factor = await db.TotpFactors.SingleAsync(item => item.UserId == UserId && item.RevokedAt == null && item.ConfirmedAt != null);
                factor.LastAcceptedTimeStep = null;
                await db.SaveChangesAsync();
            }
            var counter = new byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
            var hash = HMACSHA1.HashData(mfaSecret, counter);
            var offset = hash[^1] & 15;
            var code = (System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & int.MaxValue) % 1_000_000;
            using var proof = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = WebUtility.HtmlDecode(csrf.Groups[1].Value),
                ["Code"] = code.ToString("D6"), ["ReturnUrl"] = authorize,
            });
            using var assertion = await browser.PostAsync("/account/mfa/challenge/totp", proof);
            Assert.Equal(HttpStatusCode.Redirect, assertion.StatusCode);
        }
        if (followLoginReturn)
        {
            var loginUri = new Uri(browser.BaseAddress!, challenge.Headers.Location!);
            Assert.Equal(browser.BaseAddress!.GetLeftPart(UriPartial.Authority), loginUri.GetLeftPart(UriPartial.Authority));
            Assert.Equal("/account/login", loginUri.AbsolutePath);
            Assert.DoesNotContain("max_age=0", login.Headers.Location!.OriginalString);
            authorize = login.Headers.Location.OriginalString;
        }
        using var authorization = await browser.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        return authorization.Headers.Location!;
    }

    internal string CurrentTotpCode(DateTimeOffset? at = null)
    {
        if (mfaSecret is null) throw new InvalidOperationException("TOTP fixture is not initialized.");
        var counter = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, (at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / 30);
        var hash = HMACSHA1.HashData(mfaSecret, counter);
        var offset = hash[^1] & 15;
        return ((System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & int.MaxValue) % 1_000_000).ToString("D6");
    }

    internal static async Task<HttpStatusCode> ReadAdminAsync(HttpClient client, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/users");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    internal PandaAuthDbContext Context() => new(new DbContextOptionsBuilder<PandaAuthDbContext>()
        .UseNpgsql(ConnectionString).UseOpenIddict().Options);

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        var connection = new NpgsqlConnectionStringBuilder(ConnectionString);
        PostgresTestBoundary.ValidateEndpoint(connection, PostgresTestBoundary.SharedMode);
        if (!Regex.IsMatch(connection.Database ?? "", "^panda_protocol_test_[0-9a-f]{32}$"))
            throw new InvalidOperationException("Task-owned database required for cleanup.");
        await PostgresTestBoundary.DropOwnedDatabaseAsync(ConnectionString, "panda_protocol_test_");
    }

    internal sealed class Factory(string connection, Action<IServiceCollection>? configure,
        IReadOnlyDictionary<string, string>? settings = null, string environmentName = "Development") : WebApplicationFactory<Program>
    {
        private readonly ProtocolHostContentRoot root = new(connection, Settings(settings, environmentName),
            useProductionDataProtection: environmentName == Environments.Production);
        private static Dictionary<string, string> Settings(IReadOnlyDictionary<string, string>? overrides, string environmentName)
        {
            var values = new Dictionary<string, string>
            {
                ["Auth:Issuer"] = "http://localhost/", ["Auth:HttpsRequired"] = "false", ["Auth:Seed:Enabled"] = "false",
                ["Auth:LoginMfa:Enabled"] = "true",
            };
            if (environmentName == Environments.Production)
            {
                values["Auth:CookieSecure"] = "Always";
                values["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                values["Email:ApiKey"] = "synthetic-protocol-fixture";
                values["Email:FromAddress"] = "fixture@example.invalid";
            }
            if (overrides is not null)
                foreach (var item in overrides) values[item.Key] = item.Value;
            return values;
        }
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment(environmentName).UseContentRoot(root.Path);
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureTestServices(services =>
            {
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                configure?.Invoke(services);
            });
        }
        protected override void Dispose(bool disposing) { base.Dispose(disposing); if (disposing) root.Dispose(); }
    }
}
