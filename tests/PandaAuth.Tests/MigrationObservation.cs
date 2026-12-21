using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

// Joint host only. The verifier receives a request digest, never either browser cookie.
// A private TestServer request checks only this fixture's pre-bound ticket.
internal sealed class MigrationObservation : IStartupFilter
{
    private const string Admin = "PandaAccountAdmin";
    private const string Instance = "panda-account-admin.session-instance";
    private const string Login = LoginSessionService.Scheme;
    private const string Path = "/internal/migration/verify";
    private readonly string credential = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private HttpClient? client;
    private string? originalSid;
    private string? approved;
    private DateTimeOffset expires;
    private Func<Task<bool>>? verifyAdmin;
    private Func<Task<bool>>? verifyIssuer;
    internal bool CheckedBeforeChange { get; private set; }

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, downstream) =>
        {
            if (context.Request.Path != Path)
            {
                await downstream(context);
                return;
            }
            var request = context.Request;
            if (context.Connection.RemoteIpAddress is not { } ip || !IPAddress.IsLoopback(ip) ||
                !HttpMethods.IsPost(request.Method) || request.Headers.ContainsKey("Cookie") ||
                request.Headers.Authorization.ToString() != "Bearer " + credential ||
                approved == null || request.Headers["X-Request-Digest"].ToString() != approved ||
                verifyAdmin == null || expires <= DateTimeOffset.UtcNow)
            {
                context.Response.StatusCode = 404;
                return;
            }
            try { context.Response.StatusCode = await verifyAdmin() ? 204 : 403; }
            catch (IOException) { context.Response.StatusCode = 503; }
        });
        next(app);
    };

    internal void Attach(IServiceCollection services)
    {
        services.PostConfigure<CookieAuthenticationOptions>(Login, options =>
        {
            var signingIn = options.Events.OnSigningIn;
            var signingOut = options.Events.OnSigningOut;
            options.Events.OnSigningIn = async context =>
            {
                InvalidateOriginal(context.HttpContext, options);
                await signingIn(context);
            };
            options.Events.OnSigningOut = async context =>
            {
                InvalidateOriginal(context.HttpContext, options);
                await signingOut(context);
            };
        });
    }

    private void InvalidateOriginal(HttpContext context, CookieAuthenticationOptions options)
    {
        if (Volatile.Read(ref originalSid) is not { } sid) return;
        // Validation itself may sign out. Do not recursively authenticate during that callback.
        var cookie = options.CookieManager.GetRequestCookie(context, options.Cookie.Name!);
        if (cookie == null) return;
        var ticket = options.TicketDataFormat.Unprotect(cookie);
        if (ticket?.Principal.FindFirstValue(PandaAuthClaims.SsoSessionId) == sid)
            Interlocked.CompareExchange(ref originalSid, null, sid);
    }

    internal async Task<bool> CheckAsync(string digest)
    {
        if (client is null || verifyIssuer is null || Volatile.Read(ref originalSid) is null) return false;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Path);
            request.Headers.Authorization = new("Bearer", credential);
            request.Headers.Add("X-Request-Digest", digest);
            using var response = await client.SendAsync(request);
            return response.StatusCode == HttpStatusCode.NoContent && await verifyIssuer() &&
                Volatile.Read(ref originalSid) != null && expires > DateTimeOffset.UtcNow;
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException) { return false; }
    }

    private static DefaultHttpContext Request(IServiceProvider services, string scheme, HttpContext browser)
    {
        var context = new DefaultHttpContext { RequestServices = services };
        context.Request.Scheme = "https";
        context.Request.Host = browser.Request.Host;
        var name = Options(services, scheme).Cookie.Name!;
        context.Request.Headers.Cookie = name + "=" + browser.Request.Cookies[name];
        return context;
    }

    private static CookieAuthenticationOptions Options(IServiceProvider services, string name) =>
        services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(name);

    private static Func<Task<bool>> BindAdmin(IServiceProvider admin, DefaultHttpContext request,
        string owner, string instance)
    {
        var options = Options(admin, Admin);
        var handle = options.TicketDataFormat.Unprotect(request.Request.Cookies[options.Cookie.Name!]!);
        var key = Assert.Single(handle!.Principal.Claims).Value;
        var store = options.SessionStore!;
        return async () =>
        {
            var ticket = await store.RetrieveAsync(key);
            if (ticket == null || ticket.Properties.ExpiresUtc <= DateTimeOffset.UtcNow ||
                ticket.Properties.ExpiresUtc == null || ticket.Properties.GetString(Instance) != instance ||
                ticket.Principal.FindFirstValue("sub") != owner) return false;
            using var scope = admin.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            var scheme = await scope.ServiceProvider.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(Admin);
            var validation = new CookieValidatePrincipalContext(context, scheme!, options, ticket);
            await options.Events.ValidatePrincipal(validation);
            return validation.Principal?.FindFirstValue("sub") == owner;
        };
    }

    internal async Task ExerciseAsync(IServiceProvider issuer, IServiceProvider admin, SingleAdminBatch batch,
        HttpContext browser, string change, HttpClient probe)
    {
        await using var authScope = issuer.CreateAsyncScope();
        await using var adminScope = admin.CreateAsyncScope();
        var auth = Request(authScope.ServiceProvider, Login, browser);
        var shell = Request(adminScope.ServiceProvider, Admin, browser);
        var login = await auth.AuthenticateAsync(Login);
        var management = await shell.AuthenticateAsync(Admin);
        Assert.True(login.Succeeded);
        Assert.True(management.Succeeded);
        Assert.Equal(batch.Owner, login.Principal!.FindFirstValue(ClaimTypes.NameIdentifier));
        Assert.Equal(batch.Owner, management.Principal!.FindFirstValue("sub"));
        var instance = management.Properties!.GetString(Instance);
        Assert.NotNull(instance);
        verifyAdmin = BindAdmin(admin, shell, batch.Owner, instance);
        var original = login.Principal;
        verifyIssuer = async () =>
        {
            await using var scope = issuer.CreateAsyncScope();
            var user = await scope.ServiceProvider.GetRequiredService<UserService>().FindByIdAsync(batch.Owner);
            return user is { EmailConfirmed: true, EmailActivationPending: false } &&
                AccountSecurityVersion.Matches(original, user) && AccountAdmission.MatchesPlatformVersion(user, original);
        };
        approved = batch.ApprovedSha256;
        client = probe;
        using var manifest = JsonDocument.Parse(batch.Request);
        var deadline = DateTimeOffset.FromUnixTimeSeconds(manifest.RootElement.GetProperty("expiresAt").GetInt64());
        var loginExpiry = login.Properties!.ExpiresUtc!.Value;
        expires = loginExpiry < deadline ? loginExpiry : deadline;
        originalSid = login.Principal.FindFirstValue(PandaAuthClaims.SsoSessionId);
        using var anonymous = await probe.PostAsync(Path, null);
        Assert.Equal(HttpStatusCode.NotFound, anonymous.StatusCode);
        Assert.False(await CheckAsync(new string('0', 64)));
        Assert.True(await CheckAsync(approved));
        CheckedBeforeChange = true;

        var sessions = auth.RequestServices.GetRequiredService<LoginSessionService>();
        Assert.False(sessions.AccountSsoEnabled);
        switch (change)
        {
            case "auth-logout":
                await sessions.SignOutAsync(auth);
                break;
            case "auth-replace":
                var user = await auth.RequestServices.GetRequiredService<UserService>().FindByIdAsync(batch.Owner);
                await sessions.SignInAsync(auth, user!, false, emailLogin: true);
                break;
            case "admin-logout":
                await shell.SignOutAsync(Admin);
                break;
            case "admin-replace":
                var next = new AuthenticationProperties(new Dictionary<string, string?>(management.Properties.Items));
                next.SetString(Instance, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
                await shell.SignInAsync(Admin, management.Principal, next);
                break;
            case "unavailable":
                verifyAdmin = () => throw new IOException();
                break;
            default: throw new ArgumentOutOfRangeException(nameof(change));
        }
    }
}
