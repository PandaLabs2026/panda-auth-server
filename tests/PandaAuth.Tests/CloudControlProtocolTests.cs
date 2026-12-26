using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class CloudControlProtocolTests
{
    internal static Uri Callback(string client) => client switch
    {
        FirstPartyClients.CloudConsoleWeb => new("https://console.pandacloud.cc/callback/pandaauth"),
        FirstPartyClients.FleetAdminWeb => new("https://fleet.pandacloud.cc/callback/pandaauth"),
        FirstPartyClients.CloudOperationWeb => new("https://operation.pandacloud.cc/signin-oidc"),
        _ => throw new ArgumentOutOfRangeException(nameof(client))
    };

    internal static Uri LogoutCallback(string client) => client switch
    {
        FirstPartyClients.CloudConsoleWeb => new("https://console.pandacloud.cc/callback/logout/pandaauth"),
        FirstPartyClients.FleetAdminWeb => new("https://fleet.pandacloud.cc/callback/logout/pandaauth"),
        FirstPartyClients.CloudOperationWeb => new("https://operation.pandacloud.cc/signout-callback-oidc"),
        _ => throw new ArgumentOutOfRangeException(nameof(client))
    };

    [PostgresFact]
    public async Task Real_PKCE_encrypted_tokens_refresh_and_introspection_keep_each_existing_Web_profile_separate()
    {
        await using var fixture=await Fixture.CreateAsync();using var browser=fixture.Browser();
        foreach(var (client,allowed,denied) in new[]
        {
            (FirstPartyClients.CloudConsoleWeb,
                new[]{"cloud.resources.read","cloud.resources.manage","cloud.health.check","fleet.server.manage","fleet.platform.operate","fleet.approve"},
                new[]{"cloud.resources.summary.read","fleet.allocate","fleet.apply","fleet.retire","fleet.purge"}),
            (FirstPartyClients.FleetAdminWeb,new[]{"fleet.read","cloud.health.check"},
                new[]{"cloud.resources.read","cloud.resources.manage","cloud.resources.summary.read"}),
            (FirstPartyClients.CloudOperationWeb,new[]{"cloud.resources.summary.read"},
                new[]{"cloud.resources.read","cloud.resources.manage","cloud.health.check","fleet.read"})
        })
        {
            var token=await fixture.TokenAsync(browser,client,allowed);
            Assert.Equal(5,token.Access.Split('.').Length);
            var claims=await fixture.InspectAsync(browser,token.Access);
            AssertIdentity(claims,client,fixture.Subject,allowed);
            if(client==FirstPartyClients.CloudOperationWeb)
            {
                var session = await fixture.InspectAsync(browser,token.Access,client);
                Assert.True(session.GetProperty("active").GetBoolean());
                Assert.Equal(fixture.Subject,session.GetProperty("sub").GetString());
            }
            var time=claims.GetProperty("auth_time").GetInt64();
            using var response=await browser.PostAsync("/connect/token",new FormUrlEncodedContent(new Dictionary<string,string>
            {
                ["grant_type"]="refresh_token",["client_id"]=client,["client_secret"]="existing-fixture-secret",["refresh_token"]=token.Refresh
            }));
            Assert.Equal(HttpStatusCode.OK,response.StatusCode);
            using var refreshed=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var current=await fixture.InspectAsync(browser,refreshed.RootElement.GetProperty("access_token").GetString()!);
            AssertIdentity(current,client,fixture.Subject,allowed);
            Assert.Equal(time,current.GetProperty("auth_time").GetInt64());
            foreach(var scope in denied)
            {
                using var refused=await browser.GetAsync(Fixture.AuthorizationRequest(client,[scope]));
                Assert.Equal(HttpStatusCode.BadRequest,refused.StatusCode);
                Assert.Null(refused.Headers.Location);
                Assert.Contains("invalid_request",await refused.Content.ReadAsStringAsync(),StringComparison.Ordinal);
            }
            using var machine=await browser.PostAsync("/connect/token",new FormUrlEncodedContent(new Dictionary<string,string>
            {
                ["grant_type"]="client_credentials",["client_id"]=client,["client_secret"]="existing-fixture-secret",["scope"]=allowed[0]
            }));
            Assert.Equal(HttpStatusCode.BadRequest,machine.StatusCode);
            Assert.Contains("unauthorized_client",await machine.Content.ReadAsStringAsync(),StringComparison.Ordinal);
        }

        using var retiredCallback = await browser.GetAsync(Fixture.AuthorizationRequest(
            FirstPartyClients.FleetAdminWeb, ["fleet.read"], new Uri("https://fleet.pandacloud.cc/admin/callback/pandaauth")));
        Assert.Equal(HttpStatusCode.BadRequest, retiredCallback.StatusCode);
        Assert.Null(retiredCallback.Headers.Location);
    }

    [PostgresFact]
    public async Task Console_profile_issues_real_read_and_check_grants_without_expanding_other_clients()
    {
        await using var fixture = await Fixture.CreateAsync(consoleBrowser:true, consoleOnly:true);
        using var browser = fixture.Browser();
        var console = FirstPartyClients.CloudConsoleWeb;
        var baseline = await fixture.TokenAsync(browser, console, []);
        Assert.False(string.IsNullOrWhiteSpace(baseline.Access));
        var allowed = new[] {CloudControlScopes.ResourcesRead, CloudControlScopes.HealthCheck};
        var token = await fixture.TokenAsync(browser, console, allowed);
        Assert.Equal(5, token.Access.Split('.').Length);
        foreach (var name in allowed)
            Assert.Contains(name, (token.Scope ?? "").Split(' '));
        AssertIdentity(await fixture.InspectAsync(browser, token.Access), console, fixture.Subject, allowed);

        foreach (var (client, denied) in new[]
        {
            (console, new[] {CloudControlScopes.ResourcesManage, CloudControlScopes.SummaryRead, PandaAuthScopes.FleetApprove}),
            (FirstPartyClients.FleetAdminWeb, allowed),
            (FirstPartyClients.CloudOperationWeb, allowed),
        })
        foreach (var name in denied)
        {
            using var response = await browser.GetAsync(Fixture.AuthorizationRequest(client, [name]));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
        }
    }

    [PostgresFact]
    public async Task ExecutorHealthConsoleGetsOnlyTheFiveScopesOnFleetApi()
    {
        await using var fixture = await Fixture.CreateAsync(consoleBrowser:true, consoleOnly:true, registration: async connection =>
        {
            var folder = Directory.CreateTempSubdirectory();
            try
            {
                var config = CloudControlRegistrationTests.HealthConfig(connection, folder.FullName);
                Assert.Equal(0, await CloudControlRegistrationTests.Registration(CloudControlRegistrationTests.Health + "-batch", config));
            }
            finally { folder.Delete(true); }
        });
        using var browser = fixture.Browser();
        const string client = FirstPartyClients.CloudConsoleWeb;
        string[] allowed = ["cloud.resources.read","cloud.health.check","cloud.resources.manage","fleet.platform.operate","fleet.approve"];
        var token = await fixture.TokenAsync(browser, client, allowed);
        AssertIdentity(await fixture.InspectAsync(browser, token.Access), client, fixture.Subject, allowed);
        foreach (var denied in new[] { "fleet.server.manage","fleet.allocate","fleet.apply","fleet.retire","fleet.purge","cloud.resources.summary.read" })
        {
            using var response = await browser.GetAsync(Fixture.AuthorizationRequest(client, [denied]));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
        }
    }

    [PostgresFact]
    public async Task ConsoleHealthPreservesTheInteractiveReaderAcrossRegistrationAndRecovery()
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            IConfiguration? config = null;
            await using var fixture = await Fixture.CreateAsync(consoleBrowser: true, consoleOnly: true,
                consoleCatalog: true, registration: connection =>
                {
                    config = CloudControlRegistrationTests.HealthConfig(connection, folder.FullName);
                    return Task.CompletedTask;
                });
            Assert.NotNull(config);
            using var browser = fixture.Browser();
            const string client = FirstPartyClients.CloudConsoleWeb;
            // Pin the interactive Console requests independently of the server's evolving scope catalog.
            // The request helper adds openid and profile for both.
            string[] reader = ["email", "roles", "cloud.config.read", "cloud.config.values.read",
                "cloud.config.create", "cloud.config.approve", "cloud.config.execute", "platform.application.operator",
                "cloud.resources.read", "cloud.health.check"];
            string[] health = [..reader, "cloud.resources.manage", "fleet.platform.operate", "fleet.approve"];
            Task<int> Register(string suffix) =>
                CloudControlRegistrationTests.Registration(CloudControlRegistrationTests.Health + suffix, config);
            async Task<string> Check(string[] scopes)
            {
                var token = await fixture.TokenAsync(browser, client, scopes, offlineAccess: false);
                var result = await fixture.InspectAsync(browser, token.Access);
                Assert.True(result.GetProperty("active").GetBoolean());
                Assert.Equal(PandaMadeScopes.CloudIssuer, result.GetProperty("iss").GetString());
                Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - result.GetProperty("auth_time").GetInt64(), 0, 120);
                Assert.Equal(client, result.GetProperty("client_id").GetString());
                Assert.True(result.GetProperty("sub").GetString() == fixture.Subject);
                Assert.Equal("human", result.GetProperty("subject_type").GetString());
                Assert.Equal(new[] { "openid", "profile" }.Concat(scopes).Order(),
                    result.GetProperty("scope").GetString()!.Split(' ').Order());
                Assert.Equal(new[] { FirstPartyClients.FleetApi, CloudConfigScopes.Audience,
                        CloudConfigScopes.IntrospectionClient, FirstPartyClients.OasisAdminOperatorIntrospector }.Order(),
                    result.GetProperty("aud").EnumerateArray().Select(x => x.GetString()).Order());
                return token.Access;
            }
            async Task RefuseHealth()
            {
                using var response = await browser.GetAsync(Fixture.AuthorizationRequest(client, health, offlineAccess: false));
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
                Assert.Null(response.Headers.Location);
            }

            await Check(reader);
            await RefuseHealth();
            Assert.Equal(0, await Register("-batch"));
            var receipt = await File.ReadAllBytesAsync(Assert.Single(folder.GetFiles()).FullName);
            config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"] = Convert.ToHexStringLower(SHA256.HashData(receipt));
            var issued = await Check(health);
            Assert.Equal(0, await Register("-recover"));
            await RefuseHealth();
            // Registration recovery governs new requests. Account for previously issued tokens separately.
            await fixture.RevokeAsync(client);
            Assert.False((await fixture.InspectAsync(browser, issued)).GetProperty("active").GetBoolean());
            await Check(reader);
        }
        finally { folder.Delete(true); }
    }

    private static void AssertIdentity(JsonElement claims,string client,string subject,string[] allowed)
    {
        Assert.True(claims.GetProperty("active").GetBoolean());
        Assert.Equal(PandaMadeScopes.CloudIssuer,claims.GetProperty("iss").GetString());
        Assert.Equal(client,claims.GetProperty("client_id").GetString());
        Assert.Equal(subject,claims.GetProperty("sub").GetString());
        Assert.Equal("human",claims.GetProperty("subject_type").GetString());
        var audience=claims.GetProperty("aud");
        Assert.Equal(new[]{"fleet-api"},audience.ValueKind==JsonValueKind.Array
            ?audience.EnumerateArray().Select(value=>value.GetString()).ToArray():[audience.GetString()]);
        var scopes=claims.GetProperty("scope").GetString()!.Split(' ');
        Assert.Equal(new[]{"openid","profile","offline_access"}.Concat(allowed).Order(),scopes.Order());
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds()-claims.GetProperty("auth_time").GetInt64(),0,120);
    }

    internal sealed class Fixture : IAsyncDisposable
    {
        private const string Password="Cloud-fixture-only!892";
        private const string Verifier="cloud-control-pkce-verifier-012345678901234567890123456789";
        private readonly AuthQualityPostgresFixture database;
        private readonly Factory factory;
        internal string Subject {get;}
        private Fixture(AuthQualityPostgresFixture database,string connection,string subject,bool consoleOnly)
        {this.database=database;Subject=subject;factory=new(connection,consoleOnly);}
        internal static async Task<Fixture> CreateAsync(bool consoleBrowser=false, Func<string,Task>? registration=null,
            bool consoleOnly=false, bool consoleCatalog=false)
        {
            var database=await AuthQualityPostgresFixture.CreateAsync();
            try
            {
                await using var scope=database.Services.CreateAsyncScope();
                await CloudControlRegistrationTests.PrepareAsync(scope.ServiceProvider, consoleCatalog);
                var db=scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();var connection=db.Database.GetConnectionString()!;
                await CloudControlRegistration.ApplyOnlyAsync(scope.ServiceProvider,new AuthOptions
                    {Issuer=PandaMadeScopes.CloudIssuer,CloudControl=new(){Enabled=true,ConsoleReadAndCheckOnly=consoleOnly}});
                if(registration is not null)await registration(connection);
                var users=new ServiceCollection().AddLogging();users.AddSingleton(Options.Create(new AuthOptions()));
                users.AddDbContext<PandaAuthDbContext>(options=>options.UseNpgsql(connection).UseOpenIddict());users.AddUserStore();
                await using var userProvider=users.BuildServiceProvider();
                var user=new PandaUser { Audience = AccountAudience.Platform, UserName="cloud-control-user",Email="cloud-control@example.test",EmailConfirmed=true};
                var userStore=userProvider.GetRequiredService<UserService>();
                Assert.True((await userStore.CreateAsync(user,Password)).Succeeded);
                if(consoleBrowser)
                {
                    var roles=userProvider.GetRequiredService<RoleService>();
                    Assert.True((await roles.CreateAsync(new PandaRole{Name="cloud-admin"})).Succeeded);
                    Assert.True((await userStore.AddToRoleAsync(user,"cloud-admin")).Succeeded);
                }
                return new(database,connection,user.Id,consoleOnly);
            }
            catch {await database.DisposeAsync();throw;}
        }
        internal HttpMessageHandler Transport()=>factory.Server.CreateHandler();
        internal async Task RevokeAsync(string client)
        {
            await using var scope=factory.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<PandaAuth.Server.Features.Tokens.ITokenRevoker>()
                .RevokeUserTokensAsync(Subject,client);
        }
        internal HttpClient Browser()=>factory.CreateClient(new WebApplicationFactoryClientOptions
            {BaseAddress=new Uri(PandaMadeScopes.CloudIssuer),AllowAutoRedirect=false,HandleCookies=true});
        internal static string AuthorizationRequest(string client,IEnumerable<string> scopes,Uri? callback=null,bool offlineAccess=true)=>
            "/connect/authorize?client_id="+client+"&redirect_uri="+Uri.EscapeDataString((callback??Callback(client)).AbsoluteUri)+
            "&response_type=code&scope="+Uri.EscapeDataString("openid profile "+(offlineAccess?"offline_access ":"")+string.Join(' ',scopes))+
            "&state=cloud-control-state&nonce=cloud-control-nonce&code_challenge_method=S256&code_challenge="+
            Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));
        internal async Task<(string Access,string Refresh,string? Scope)> TokenAsync(HttpClient browser,string client,IEnumerable<string> scopes,bool offlineAccess=true)
        {
            var authorize=AuthorizationRequest(client,scopes,offlineAccess:offlineAccess);
            using var redirect=await browser.GetAsync(authorize);
            Assert.Equal(HttpStatusCode.Redirect,redirect.StatusCode);
            var location=redirect.Headers.Location!;
            if(location.OriginalString.Contains("/account/login",StringComparison.OrdinalIgnoreCase))
            {
                using var page=await browser.GetAsync(location.IsAbsoluteUri?location.PathAndQuery:location.OriginalString);
                var hidden=Regex.Match(await page.Content.ReadAsStringAsync(),"name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
                Assert.True(hidden.Success);
                using var login=await browser.PostAsync("/account/login",new FormUrlEncodedContent(new Dictionary<string,string>
                {
                    ["__RequestVerificationToken"]=WebUtility.HtmlDecode(hidden.Groups[1].Value),
                    ["UserName"]="cloud-control-user",["Password"]=Password,["ReturnUrl"]=authorize
                }));
                Assert.Equal(HttpStatusCode.Redirect,login.StatusCode);
                using var authorized=await browser.GetAsync(authorize);Assert.Equal(HttpStatusCode.Redirect,authorized.StatusCode);
                location=authorized.Headers.Location!;
            }
            Assert.Equal(Callback(client), new Uri(location.GetLeftPart(UriPartial.Path)));
            var query=QueryHelpers.ParseQuery(location.Query);Assert.Equal("cloud-control-state",query["state"].ToString());
            Assert.True(query.ContainsKey("code"));
            using var exchange=await browser.PostAsync("/connect/token",new FormUrlEncodedContent(new Dictionary<string,string>
            {
                ["client_id"]=client,["client_secret"]="existing-fixture-secret",["grant_type"]="authorization_code",
                ["code"]=query["code"].ToString(),["redirect_uri"]=Callback(client).AbsoluteUri,["code_verifier"]=Verifier
            }));
            Assert.Equal(HttpStatusCode.OK,exchange.StatusCode);
            using var json=JsonDocument.Parse(await exchange.Content.ReadAsStringAsync());
            if (!offlineAccess) Assert.False(json.RootElement.TryGetProperty("refresh_token", out _));
            return (json.RootElement.GetProperty("access_token").GetString()!,
                offlineAccess ? json.RootElement.GetProperty("refresh_token").GetString()! : "",
                json.RootElement.TryGetProperty("scope",out var scope) ? scope.GetString() : null);
        }
        internal async Task<JsonElement> InspectAsync(HttpClient browser,string token,string clientId="fleet-api")
        {
            using var response=await browser.PostAsync("/connect/introspect",new FormUrlEncodedContent(new Dictionary<string,string>
                {["client_id"]=clientId,["client_secret"]=clientId=="fleet-api"?"api-fixture-secret":"existing-fixture-secret",["token"]=token}));
            Assert.Equal(HttpStatusCode.OK,response.StatusCode);using var json=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            return json.RootElement.Clone();
        }
        public async ValueTask DisposeAsync(){await factory.DisposeAsync();await database.DisposeAsync();}
    }
    private sealed class Factory(string connection,bool consoleOnly) : WebApplicationFactory<Program>
    {
        private readonly ProtocolHostContentRoot root=new(connection,new Dictionary<string,string>
        {
            ["Auth:Issuer"]=PandaMadeScopes.CloudIssuer,["Auth:HttpsRequired"]="false",["Auth:Seed:Enabled"]="false",
            ["Auth:CloudControl:Enabled"]="true",
            ["Auth:CloudControl:ConsoleReadAndCheckOnly"]=consoleOnly.ToString()
        });
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");builder.UseContentRoot(root.Path);builder.ConfigureLogging(logging=>logging.ClearProviders());
            builder.ConfigureTestServices(services=>services.AddDataProtection().UseEphemeralDataProtectionProvider());
        }
        protected override void Dispose(bool disposing){base.Dispose(disposing);if(disposing)root.Dispose();}
    }
}
