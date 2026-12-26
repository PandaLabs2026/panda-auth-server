extern alias AccountAdmin;
extern alias IdentityWorkspace;

using System.Diagnostics;
using System.IO.Pipes;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Xunit;

namespace PandaAuth.Tests;

public sealed partial class PandaAccountBrowserJointTests
{
    // Fixture only. One private duplex pipe per HTTP request. Send only the
    // management request across it. The login principal stays on the Auth side.
    private sealed record Message(string? Method, Uri? Url, int Status, Dictionary<string,string[]> Headers, byte[]? Body,
        string? Failure = null)
    {
        public static async Task<Message> Pack(HttpRequestMessage? request, HttpResponseMessage? response, CancellationToken ct)
        {
            var content = request is null ? response!.Content : request.Content;
            var body = content is null ? null : await content.ReadAsByteArrayAsync(ct);
            var headers = (request?.Headers.AsEnumerable() ?? response!.Headers.AsEnumerable())
                .Concat(content?.Headers.AsEnumerable() ?? [])
                .ToDictionary(h => h.Key, h => h.Value.ToArray(), StringComparer.OrdinalIgnoreCase);
            return new(request?.Method.Method, request?.RequestUri, (int)(response?.StatusCode ?? 0), headers, body);
        }

        public HttpRequestMessage Request()
        {
            var request = new HttpRequestMessage(new HttpMethod(Method!), Url);
            if (Body is not null) request.Content = new ByteArrayContent(Body);
            foreach (var (key, value) in Headers)
                if (!request.Headers.TryAddWithoutValidation(key, value)) request.Content!.Headers.TryAddWithoutValidation(key, value);
            return request;
        }

        public HttpResponseMessage Response(HttpRequestMessage request)
        {
            if (Status == 0) throw new HttpRequestException("Fixture backchannel interrupted");
            var response = new HttpResponseMessage((System.Net.HttpStatusCode)Status) { RequestMessage = request };
            response.Content = new ByteArrayContent(Body ?? []);
            foreach (var (key, value) in Headers)
                if (!response.Headers.TryAddWithoutValidation(key, value)) response.Content.Headers.TryAddWithoutValidation(key, value);
            return response;
        }
    }

    private sealed class Exchange(Stream pipe)
    {
        public string? Failure;
        private readonly StreamReader reader = new(pipe, System.Text.Encoding.UTF8, false, 4096, leaveOpen: true);
        private readonly SemaphoreSlim writing = new(1);
        public async Task Write(Message frame, CancellationToken ct) =>
            await pipe.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(frame).Append((byte)'\n').ToArray(), ct);
        public async Task<Message> Read(CancellationToken ct) =>
            JsonSerializer.Deserialize<Message>(await reader.ReadLineAsync(ct) ?? throw new EndOfStreamException())!;
        public async Task<HttpResponseMessage> Callback(HttpRequestMessage request, CancellationToken ct)
        {
            await writing.WaitAsync(ct);
            try
            {
                await Write(await Message.Pack(request, null, ct), ct);
                return (await Read(ct)).Response(request);
            }
            finally { writing.Release(); }
        }
    }

    private sealed class CloudProcess : HttpMessageHandler
    {
        private readonly Process child;
        private readonly HttpMessageInvoker backend;
        private readonly SemaphoreSlim opening = new(1);
        private readonly CancellationTokenSource exited = new();
        private readonly bool workspace;
        internal int Id => child.Id;
        internal int Calls;
        internal string? LastFailure;
        internal bool DisconnectRedemption;
        internal int Disconnects;
        internal Func<CancellationToken, Task>? BeforeRedemption;

        internal CloudProcess(bool identity, HttpMessageHandler backchannel)
        {
            workspace = identity;
            backend = new HttpMessageInvoker(backchannel);
            var start = new ProcessStartInfo(Path.Combine(Required("DOTNET_ROOT"), "dotnet"))
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                UseShellExecute = false, WorkingDirectory = AppContext.BaseDirectory
            };
            start.ArgumentList.Add(typeof(CloudProcess).Assembly.Location);
            start.ArgumentList.Add(identity ? "--test-cloud-5213" : "--test-cloud-admin");
            start.Environment.Clear();
            foreach (var name in new[] { "DOTNET_ROOT", "TMPDIR", "DOTNET_PROCESSOR_COUNT", "DOTNET_EnableDiagnostics" })
                start.Environment[name] = Environment.GetEnvironmentVariable(name);
            if (!identity) start.Environment["PANDA_ACCOUNT_ADMIN_ROOT"] = Required("PANDA_ACCOUNT_ADMIN_ROOT");
            child = Process.Start(start)!;
            child.Exited += (_, _) => exited.Cancel();
            child.EnableRaisingEvents = true;
            child.BeginOutputReadLine();
            child.BeginErrorReadLine();
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            using var active = CancellationTokenSource.CreateLinkedTokenSource(ct, exited.Token);
            var cancel = active.Token;
            var name = "c" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));
            await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await opening.WaitAsync(cancel);
            try { await child.StandardInput.WriteLineAsync(name.AsMemory(), cancel); }
            finally { opening.Release(); }
            await pipe.WaitForConnectionAsync(cancel);
            var exchange = new Exchange(pipe);
            var input = await Message.Pack(request, null, cancel);
            if (input.Headers.TryGetValue("Cookie", out var cookies))
                Assert.DoesNotContain(cookies, item => item.Contains("PandaAuth.Login") || item.Contains("PandaAuth.PublicLogin"));
            await exchange.Write(input, cancel);
            Interlocked.Increment(ref Calls);
            while (true)
            {
                var frame = await exchange.Read(cancel);
                if (frame.Method is null)
                {
                    if (frame.Failure is not null) LastFailure = frame.Failure;
                    return frame.Response(request);
                }
                using var outbound = frame.Request();
                if (BeforeRedemption is { } probe && outbound.RequestUri!.AbsolutePath == "/admin-api/hosted-actions/redeem")
                    await probe(cancel);
                if (workspace && DisconnectRedemption && outbound.RequestUri!.AbsolutePath == "/admin-api/hosted-actions/redeem")
                {
                    // Break the return path before Auth receives any redemption.
                    Interlocked.Increment(ref Disconnects);
                    return new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable);
                }
                Message reply;
                try
                {
                    using var response = await backend.SendAsync(outbound, cancel);
                    reply = await Message.Pack(null, response, cancel);
                }
                catch (HttpRequestException)
                {
                    // Deliver the failure to the calling service, never an exception body.
                    reply = new(null, null, 0, new(), null);
                }
                await exchange.Write(reply, cancel);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                child.StandardInput.Close();
                child.WaitForExit();
                var code = child.ExitCode;
                child.Dispose();
                backend.Dispose();
                opening.Dispose();
                exited.Dispose();
                Assert.True(code == 0, $"Cloud {(workspace ? "workspace" : "admin")} child exited with {code}");
            }
            base.Dispose(disposing);
        }
    }

    private sealed class WorkspaceChannel(HttpMessageInvoker auth, HttpMessageInvoker identity) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            (request.RequestUri is { Scheme: "https", Host: "auth.pandacloud.cc", IsDefaultPort: true } ? auth : identity)
                .SendAsync(request, ct);
    }

    private static readonly AsyncLocal<Exchange?> CurrentExchange = new();

    // Child diagnostics never return an error page, message, URL, header value or stack arguments.
    private sealed class ChildFailures : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;
        public void Dispose() { }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => level >= LogLevel.Error;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error,
            Func<TState, Exception?, string> format)
        {
            if (error is null || CurrentExchange.Value is not { } exchange) return;
            var cause = error.GetBaseException();
            var frames = new StackTrace(cause).GetFrames().Take(5).Select(f => f.GetMethod()?.DeclaringType?.Name);
            exchange.Failure = cause.GetType().Name + " " + string.Join(" ", frames);
        }
    }

    private sealed class ReplyChannel : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            (CurrentExchange.Value ?? throw new InvalidOperationException("No active browser request")).Callback(request, ct);
    }

    private static async Task<int> Main(string[] args)
    {
        if (args is not ["--test-cloud-admin" or "--test-cloud-5213"] || !Console.IsInputRedirected ||
            Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES") is not null) return 2;
        var workspace = args[0] == "--test-cloud-5213";
        using var keys = new FixtureDirectory();
        using var oidc = new HttpClient(new ReplyChannel());
        void Configure(IWebHostBuilder builder)
        {
            builder.UseEnvironment(Environments.Development)
                .UseContentRoot(workspace ? keys.Path : Required("PANDA_ACCOUNT_ADMIN_ROOT"));
            if (workspace)
            {
                builder.UseSetting("IdentityWorkspace:PublicOrigin", AccountOrigin);
                builder.UseSetting("IdentityWorkspace:Issuer", Issuer);
                builder.UseSetting("IdentityWorkspace:ShellOrigin", "http://127.0.0.1:5212/");
                builder.UseSetting("IdentityWorkspace:AuthApiOrigin", "http://127.0.0.1:5200/");
                builder.UseSetting("IdentityWorkspace:KeyDirectory", keys.Path);
                builder.UseSetting("IdentityWorkspace:ClientSecret", SecurityProtocolFixture.Secret);
                builder.UseSetting("IdentityWorkspace:ShellSecret", ShellSecret);
                builder.UseSetting("IdentityWorkspace:ActionChannelSecret", ActionSecret);
                builder.UseSetting("IdentityWorkspace:CloudRoleOnly", "true");
            }
            else
            {
                builder.UseSetting("Admin:RequireApplicationGrants", "true");
                builder.UseSetting("Admin:SharedLogoutEnabled", "true");
                builder.UseSetting("Admin:IdentityWorkspaceInternalOrigin", "http://127.0.0.1:5213/");
                builder.UseSetting("Admin:PublicOrigin", AccountOrigin);
                builder.UseSetting("Admin:OperationsOrigin", "http://127.0.0.1:1/");
                builder.UseSetting("Admin:OperationsToken", new string('f', 64));
                builder.UseSetting("Admin:IdentityWorkspaceSecret", ShellSecret);
                builder.UseSetting("Auth:ClientId", OperatorClient);
                builder.UseSetting("Auth:ClientSecret", SecurityProtocolFixture.Secret);
                builder.UseSetting("Auth:DataProtectionKeyPath", keys.Path);
            }
            builder.ConfigureLogging(logging => logging.ClearProviders().AddProvider(new ChildFailures()));
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<IStartupFilter>(new LoopbackPeer());
                services.ConfigureAll<HttpClientFactoryOptions>(options =>
                    options.HttpMessageHandlerBuilderActions.Add(http => http.AdditionalHandlers.Add(new ReplyChannel())));
                services.PostConfigure<OpenIdConnectOptions>(workspace ? "AccountIdentityWorkspaceOidc" : "PandaAuth", options =>
                {
                    options.Backchannel = oidc;
                    options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                        Issuer + ".well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
                        new HttpDocumentRetriever(oidc));
                });
            });
        }
        await using var shell = workspace ? null : new WebApplicationFactory<AccountAdmin::Program>().WithWebHostBuilder(Configure);
        await using var identity = workspace ? new WebApplicationFactory<IdentityWorkspace::Program>().WithWebHostBuilder(Configure) : null;
        var server = identity?.Server ?? shell!.Server;
        server.PreserveExecutionContext = true; // Carries this request's reply stream within the child only.
        using var host = new HttpMessageInvoker(server.CreateHandler());
        var tasks = new List<Task>();
        while (await Console.In.ReadLineAsync() is { } name)
        {
            if (name.Length != 25 || name[0] != 'c' || !name.Skip(1).All(char.IsAsciiHexDigitUpper)) return 3;
            tasks.Add(ServeAsync(name, host));
        }
        await Task.WhenAll(tasks);
        return 0;
    }

    private static async Task ServeAsync(string name, HttpMessageInvoker host)
    {
        await using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync();
        var link = new Exchange(pipe);
        CurrentExchange.Value = link;
        try
        {
            using var input = (await link.Read(default)).Request();
            using var output = await host.SendAsync(input, default);
            var reply = (int)output.StatusCode == 500
                ? new Message(null, null, 500, new(), null, link.Failure ?? "unclassified")
                : await Message.Pack(null, output, default);
            await link.Write(reply, default);
        }
        catch (IOException) when (!pipe.IsConnected) { /* Browser disconnected mid-request. */ }
        finally { CurrentExchange.Value = null; }
    }
}
