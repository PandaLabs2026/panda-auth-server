extern alias AccountWeb;
extern alias AccountAdmin;

using System.Diagnostics;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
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
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using Xunit.Abstractions;

namespace PandaAuth.Tests;

public sealed class PandaAccountBrowserJointTests(ITestOutputHelper output)
{
    private const string Issuer = "https://auth.pandacloud.cc/";
    private const string AccountOrigin = "https://account.pandacloud.cc/";
    private const string Client = "panda-account-web";
    private const string OperatorSubject = "ffe34276d82143239ca92c6a581e8007";
    private const string OperatorClient = "panda-account-admin-web";
    private const string SessionSecret = "synthetic-public-account-browser-session-secret";

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public Task BrowserRegistersAndSubscribesThroughRealServices(bool emailOnly) => RunJointAsync(unified: false, emailOnly);

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public Task PlatformAccountOpensPublicAccountCenterWithTheSameSubject(bool emailOnly) => RunJointAsync(unified: true, emailOnly);

    [PostgresFact]
    public Task AccountSecurityReturnsToTheOriginalBrowserSession() =>
        RunJointAsync(unified: true, emailOnly: false, hostedSecurity: true);

    private async Task RunJointAsync(bool unified, bool emailOnly, bool hostedSecurity = false)
    {
        var webRoot = Required("PANDA_ACCOUNT_WEB_ROOT");
        var billing = new Uri(hostedSecurity ? "http://127.0.0.1:1/" : Required("ACCOUNT_TEST_URL"));
        var hostedAssets = hostedSecurity ? Path.Combine(Required("PANDA_AUTH_HOSTED_ME_ROOT"), "src/PandaAuth.Me/wwwroot/me") : null;
        if (hostedAssets is not null) Assert.True(File.Exists(Path.Combine(hostedAssets, "index.html")));
        Assert.True(billing.IsLoopback);
        Assert.True(File.Exists(Path.Combine(webRoot, "src/PandaAuth.Me/wwwroot/me/index.html")));
        var mail = new PublicRegistrationProtocolTests.RegistrationMail();
        await using var auth = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Issuer, ["Auth:HttpsRequired"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = unified.ToString(),
            ["Auth:EmailLogin:PublicEnabled"] = emailOnly.ToString(),
            ["Auth:EmailLogin:PlatformEnabled"] = emailOnly.ToString(),
            [AuthorizationController.SuppressLegacyNameKey] = emailOnly.ToString(),
            [PublicRegistrationController.EnabledConfiguration] = "true",
            ["Auth:PublicRegistration:ClientAllowlist"] = Client,
            ["Profile:Enabled"] = "true", ["Profile:AllowedClients:0"] = Client,
            ["Profile:HostedSecurityClientId"] = hostedSecurity ? Client : "",
            ["Profile:HostedSecurityReturnUri"] = hostedSecurity ? AccountOrigin + "me/security" : "",
        }, userId: OperatorSubject);
        await RegisterClientAsync(auth);

        using var authTransport = new HttpMessageInvoker(auth.Host.Server.CreateHandler());
        await using var web = new WebApplicationFactory<AccountWeb::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Development).UseContentRoot(Path.Combine(webRoot, "src/PandaAuth.Me"));
            builder.UseSetting("Auth:Issuer", Issuer);
            builder.UseSetting("Auth:IdpInternalBaseAddress", Issuer);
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
            if (hostedSecurity)
                builder.UseSetting("AccountCenter:HostedSecurityEnabled", "true");
            else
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
                    http => http.AdditionalHandlers.Add(new RouteAuthBackchannel(authTransport, billing))));
            });
        });
        using var webTransport = new HttpMessageInvoker(web.Server.CreateHandler());
        using var adminKeys = new FixtureDirectory();
        using var adminBackchannel = new HttpClient(new RouteAuthBackchannel(authTransport, billing)
        {
            InnerHandler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false },
        });
        await using var admin = new WebApplicationFactory<AccountAdmin::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Development).UseContentRoot(Required("PANDA_ACCOUNT_ADMIN_ROOT"));
            builder.UseSetting("Admin:PublicOrigin", AccountOrigin);
            builder.UseSetting("Admin:OperationsOrigin", billing.AbsoluteUri);
            builder.UseSetting("Admin:OperationsToken", hostedSecurity ? new string('f', 64) : Required("ACCOUNT_TEST_OPERATIONS_TOKEN"));
            builder.UseSetting("Auth:ClientId", OperatorClient);
            builder.UseSetting("Auth:ClientSecret", SecurityProtocolFixture.Secret);
            builder.UseSetting("Auth:DataProtectionKeyPath", adminKeys.Path);
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.ConfigureServices(services =>
            {
                services.ConfigureAll<HttpClientFactoryOptions>(options =>
                    options.HttpMessageHandlerBuilderActions.Add(http =>
                        http.AdditionalHandlers.Add(new RouteAuthBackchannel(authTransport, billing))));
                services.PostConfigure<OpenIdConnectOptions>("PandaAuth", options =>
                {
                    options.Backchannel = adminBackchannel;
                    options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                        Issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                        new HttpDocumentRetriever(adminBackchannel));
                });
            });
        });
        using var adminTransport = hostedSecurity ? null : new HttpMessageInvoker(admin.Server.CreateHandler());
        using var key = RSA.Create(2048);
        var certificateRequest = new CertificateRequest("CN=auth.pandacloud.cc", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("auth.pandacloud.cc");
        names.AddDnsName("account.pandacloud.cc");
        certificateRequest.CertificateExtensions.Add(names.Build());
        using var certificate = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(certificate)));
        await using var gateway = builder.Build();
        var journey = new ConcurrentQueue<string>();
        var contentTypes = new FileExtensionContentTypeProvider();
        gateway.Run(async context =>
        {
            var host = context.Request.Host.Host;
            if (host == "auth.pandacloud.cc" && context.Request.Path == "/__fixture/mail")
            {
                await context.Response.WriteAsJsonAsync(new { proof = mail.Proof });
                return;
            }
            if (host == "auth.pandacloud.cc" && context.Request.Path == "/__fixture/operator")
            {
                await context.Response.WriteAsJsonAsync(new { password = auth.AdminPassword });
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
            var transport = host switch
            {
                "auth.pandacloud.cc" => authTransport,
                "account.pandacloud.cc" when context.Request.Path.StartsWithSegments("/me") => webTransport,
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
                await RelayAsync(context, transport);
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
        try { await RunBrowserAsync(port, Convert.ToBase64String(SHA256.HashData(key.ExportSubjectPublicKeyInfo())), unified, emailOnly, hostedSecurity); }
        catch
        {
            output.WriteLine(string.Join(Environment.NewLine, journey));
            throw;
        }
        await gateway.StopAsync();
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

    private static async Task RelayAsync(HttpContext context, HttpMessageInvoker transport)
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
        await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
    }

    private static async Task RunBrowserAsync(int port, string certificatePin, bool unified, bool emailOnly, bool hostedSecurity)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(Required("PANDA_ACCOUNT_TEST_NODE"))
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
                ArgumentList =
                {
                    Path.Combine(AppContext.BaseDirectory, "Fixtures/PandaAccount/browser.mjs"),
                    port.ToString(System.Globalization.CultureInfo.InvariantCulture), certificatePin,
                    unified ? OperatorSubject : string.Empty,
                    emailOnly ? "email" : "legacy",
                    hostedSecurity ? "hosted-security" : string.Empty,
                },
            },
        };
        Assert.True(process.Start());
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        var hasProductSteps = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_ACCOUNT_TEST_STATUS_CONTROL"));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(hasProductSteps ? 180 : 100));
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

    private sealed class RouteAuthBackchannel(HttpMessageInvoker auth, Uri billing) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is { } uri)
            {
                if (uri.Scheme == "https" && uri.Host == "auth.pandacloud.cc" && uri.IsDefaultPort)
                    return auth.SendAsync(request, cancellationToken);
                if (uri.IsLoopback && uri.Port == billing.Port) return base.SendAsync(request, cancellationToken);
            }
            throw new InvalidOperationException("Browser joint fixture refused a non-fixture destination.");
        }
    }
}
