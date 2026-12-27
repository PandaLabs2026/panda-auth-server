using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static PandaAuth.Tests.PublicRegistrationProtocolTests;

namespace PandaAuth.Tests;

public sealed partial class PandaAccountBrowserJointTests
{
    // The two controls prove that this browser would catch each original failure:
    // the visible issuer and a long authorization transaction on the Account form.
    [PostgresTheory]
    [InlineData(false, false, "bamboo-control-legacy")]
    [InlineData(false, true, "bamboo-control-shared")]
    [InlineData(true, false, "bamboo-entry")]
    [InlineData(true, true, "bamboo-entry-shared")]
    [InlineData(true, false, "bamboo-entry-mfa")]
    public async Task BambooEntryUsesPairedAccountSite(bool entry, bool shared, string journey)
    {
        const string client = "bamboo-web";
        var mail = new RegistrationMail();
        await using var auth = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(mail);
            services.RemoveAll<IPwnedPasswordChecker>();
            services.AddSingleton<IPwnedPasswordChecker>(new StubPwnedChecker());
        }, new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Issuer, ["Auth:HttpsRequired"] = "true",
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:EmailLogin:BambooWebEnabled"] = "true",
            ["Auth:EmailLogin:AccountWebEnabled"] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
            ["Profile:CurrentVerifiedEmailClients"] = client,
            ["Auth:AccountEntry:Mode"] = entry ? (shared ? "Shared" : "Isolated") : "Off",
            ["Auth:AccountEntry:ClientId"] = client,
            ["Auth:AccountEntry:RedirectUri"] = "https://bamboo.pandacloud.cc/callback/pandaauth",
            ["Auth:AccountEntry:DisplayName"] = "Bamboo",
            [PublicRegistrationController.EnabledConfiguration] = "true",
            ["Auth:PublicRegistration:ClientAllowlist"] = client
        });
        var recovery = journey == "bamboo-entry-mfa";
        if (recovery) await auth.EnableTotpAsync(administrator: false);
        using var root = new FixtureDirectory();
        using var keys = new FixtureDirectory();
        using var channel = auth.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(Issuer), AllowAutoRedirect = false, HandleCookies = false
        });
        await using var bamboo = await BambooInternetJointTests.BrowserHostAsync(auth,
            Required("PANDA_BAMBOO_INTERNET_DIST"), keys.Path, channel, shared, entry);
        await bamboo.StartAsync();
        using var product = new HttpMessageInvoker(bamboo.GetTestServer().CreateHandler());
        using var accounts = new HttpMessageInvoker(auth.Host.Server.CreateHandler());
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        await using var bridge = builder.Build();
        bridge.Run(async context =>
        {
            var request = context.Request;
            switch (request.Host.Host)
            {
                case "account.pandacloud.cc" when request.Path == "/__fixture/mail":
                    context.Response.Headers.CacheControl = "no-store";
                    await context.Response.WriteAsJsonAsync(new
                    {
                        proof = mail.Proof,
                        totp = recovery ? auth.CurrentTotpCode() : null
                    });
                    break;
                case "account.pandacloud.cc" when request.Path == "/me/pandaaccount-logo-horizontal.png":
                    context.Response.ContentType = "image/png";
                    await context.Response.SendFileAsync(Required("PANDA_ACCOUNT_TEST_LOGO"));
                    break;
                case "account.pandacloud.cc":
                case "auth.pandacloud.cc" when !entry:
                    await RelayAsync(context, accounts);
                    break;
                case "bamboo.pandacloud.cc":
                    await RelayAsync(context, product);
                    break;
                default:
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    break;
            }
        });
        await bridge.StartAsync();
        using var key = RSA.Create(2048);
        var certificate = new CertificateRequest("CN=account.pandacloud.cc", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in new[] { "account", "auth", "bamboo" }) names.AddDnsName(host + ".pandacloud.cc");
        certificate.CertificateExtensions.Add(names.Build());
        using var tls = certificate.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(15));
        await File.WriteAllTextAsync(Path.Combine(root.Path, "edge.crt"), tls.ExportCertificatePem());
        await File.WriteAllTextAsync(Path.Combine(root.Path, "edge.key"), key.ExportPkcs8PrivateKeyPem());
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        using var caddy = new Process
        {
            StartInfo = new ProcessStartInfo("/usr/bin/python3")
            {
                WorkingDirectory = root.Path,
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                ArgumentList =
                {
                    "-IB", Path.Combine(AppContext.BaseDirectory, "Fixtures/PandaAccount/entry-caddy.py"),
                    port.ToString(), new Uri(bridge.Urls.Single()).Port.ToString()
                }
            }
        };
        Assert.True(caddy.Start());
        caddy.BeginErrorReadLine();
        caddy.BeginOutputReadLine();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            while (true)
            {
                Assert.False(caddy.HasExited, "The disposable paired Account site failed to start.");
                using var socket = new TcpClient();
                try { await socket.ConnectAsync(IPAddress.Loopback, port, timeout.Token); break; }
                catch (SocketException) { await Task.Delay(100, timeout.Token); }
            }
            var result = await RunBrowserAsync(port, Convert.ToBase64String(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
                true, true, false, false, false, false, null, false, false, false, false, false, false, null, journey, null);
            Assert.Contains("Bamboo browser checks passed", result);
            output.WriteLine(result);
        }
        finally
        {
            if (!caddy.HasExited) caddy.Kill(entireProcessTree: true);
            await caddy.WaitForExitAsync();
            await bridge.StopAsync();
            await bamboo.StopAsync();
        }
        // The runner checks the actual completed journeys, independently of test discovery.
        var receipt = Path.Combine(Required("PANDA_ENTRY_RESULTS"), journey);
        using var completed = new FileStream(receipt, FileMode.CreateNew, FileAccess.Write);
    }
}
