using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace PandaAuth.Tests;

public sealed partial class PandaAccountBrowserJointTests
{
    // Synthetic Linux fixture. A fresh pair of private sockets lives for ONE submission.
    // No reusable key, cookie or request header identifies the login verification.
    private static async Task<int> ThroughCloudEdgeAsync(HttpContext browser,
        Func<HttpContext, Task<ClaimsPrincipal?>> readLogin,
        Func<HttpContext, ClaimsPrincipal?, Task> complete, bool dropBinding)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var directory = Directory.CreateTempSubdirectory("edge-");
        try
        {
            var edge = Path.Combine(directory.FullName, "e");
            var upstream = Path.Combine(directory.FullName, "u");
            var config = Path.Combine(directory.FullName, "Caddyfile");
            if (directory.FullName.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('/' or '.' or '-' or '_')))
                throw new InvalidOperationException("Use a private fixture directory with simple path components.");
            await File.WriteAllTextAsync(config, $$"""
            {
                admin off
                auto_https off
            }
            http://account.pandacloud.cc {
                bind unix/{{edge}}
                @complete {
                    method POST
                    path /admin/api/identity/actions/complete
                }
                route @complete {
                    request_header -Authorization
                    request_header -X-Panda-*
                    forward_auth unix/{{upstream}} {
                        uri /verify-current
                        header_up -RequestVerificationToken
                        header_up Cookie "PandaAuth.Login.v2={http.request.cookie.PandaAuth.Login.v2}; PandaAuth.PublicLogin.v1={http.request.cookie.PandaAuth.PublicLogin.v1}"
                    }
                    reverse_proxy unix/{{upstream}} {
                        header_up Cookie "__Host-PandaAccountAdmin={http.request.cookie.__Host-PandaAccountAdmin}; __Host-PandaAccountIdentity={http.request.cookie.__Host-PandaAccountIdentity}; __Host-PandaAccountIdentityCsrf={http.request.cookie.__Host-PandaAccountIdentityCsrf}"
                    }
                }
                respond 403
            }
            """);
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(options => options.ListenUnixSocket(upstream));
            await using var app = builder.Build();
            ClaimsPrincipal? verified = null;
            int phase = 0;
            app.Run(async request =>
            {
                var input = request.Request;
                Assert.False(input.Headers.ContainsKey("Authorization"));
                Assert.DoesNotContain(input.Headers.Keys, key => key.StartsWith("X-Panda-", StringComparison.OrdinalIgnoreCase));
                if (input.Method == "GET" && input.Path == "/verify-current" &&
                    Interlocked.CompareExchange(ref phase, 1, 0) == 0)
                {
                    Assert.False(input.Headers.ContainsKey("RequestVerificationToken"));
                    Assert.All(input.Cookies.Keys, name => Assert.True(name is "PandaAuth.Login.v2" or "PandaAuth.PublicLogin.v1"));
                    var principal = await readLogin(request);
                    if (principal is null)
                    {
                        request.Response.StatusCode = 403;
                        Volatile.Write(ref phase, -1);
                        return;
                    }
                    if (!dropBinding) verified = principal;
                    Volatile.Write(ref phase, 2);
                    request.Response.StatusCode = 204;
                    return;
                }
                if (input.Method != "POST" || input.Path != "/admin/api/identity/actions/complete" ||
                    Interlocked.CompareExchange(ref phase, 3, 2) != 2)
                {
                    request.Response.StatusCode = 403;
                    return;
                }
                Assert.All(input.Cookies.Keys, name => Assert.True(name is "__Host-PandaAccountAdmin"
                    or "__Host-PandaAccountIdentity" or "__Host-PandaAccountIdentityCsrf"));
                await complete(request, Interlocked.Exchange(ref verified, null));
            });
            await app.StartAsync(browser.RequestAborted);
            var start = new ProcessStartInfo(Required("PANDA_ACCOUNT_TEST_CADDY"))
            {
                UseShellExecute = false, WorkingDirectory = directory.FullName,
                RedirectStandardError = true, RedirectStandardOutput = true,
                ArgumentList = { "run", "--config", config, "--adapter", "caddyfile" }
            };
            start.Environment.Clear();
            start.Environment["HOME"] = directory.FullName;
            start.Environment["TMPDIR"] = directory.FullName;
            using var child = Process.Start(start) ?? throw new InvalidOperationException("Cannot start isolated Caddy.");
            Task drain = Task.CompletedTask;
            try
            {
                child.BeginOutputReadLine();
                while (true)
                {
                    var line = await child.StandardError.ReadLineAsync(browser.RequestAborted)
                        ?? throw new InvalidOperationException("Isolated Caddy exited before serving.");
                    if (line.Contains("serving initial configuration", StringComparison.Ordinal)) break;
                }
                drain = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
                using var transport = new HttpMessageInvoker(new SocketsHttpHandler
                {
                    AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                    ConnectCallback = async (_, token) =>
                    {
                        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                        try
                        {
                            await socket.ConnectAsync(new UnixDomainSocketEndPoint(edge), token);
                            return new NetworkStream(socket, ownsSocket: true);
                        }
                        catch { socket.Dispose(); throw; }
                    }
                });
                browser.Request.Headers.Authorization = "Bearer fixture-untrusted";
                browser.Request.Headers["X-Panda-Identity-Workspace"] = "fixture-untrusted";
                browser.Request.Headers["X-Panda-Admin-Action"] = "fixture-untrusted";
                await RelayAsync(browser, transport, unixSocket: true);
                Assert.True(Volatile.Read(ref phase) is -1 or 3);
                return child.Id;
            }
            finally
            {
                if (!child.HasExited) child.Kill();
                await child.WaitForExitAsync();
                await drain;
                await app.StopAsync();
            }
        }
        finally { directory.Delete(recursive: true); }
    }
}
