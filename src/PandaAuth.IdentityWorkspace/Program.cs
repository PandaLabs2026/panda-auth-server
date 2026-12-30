using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using PandaAuth.IdentityWorkspace;
using PandaAuth.Shared;

const string cookieScheme = "AccountIdentityWorkspace";
const string oidcScheme = "AccountIdentityWorkspaceOidc";
const string root = "/admin/identity";
const string api = "/admin/api/identity";
const string cleanup = "/internal/identity/shell-revocations";

var builder = WebApplication.CreateBuilder(args);
var settings = WorkspaceSettings.Read(builder.Configuration);
var userSearchEnabled = builder.Configuration.GetValue<bool>("IdentityWorkspace:UserSearchEnabled");
var cleanupAuthorization = Encoding.ASCII.GetBytes("Bearer " + settings.ShellSecret);
builder.Services.AddSingleton(settings);
builder.Services.AddSingleton<AccountShell>();
builder.Services.AddSingleton<IdentityTickets>();
builder.Services.AddSingleton<HostedIdentityActions>();
builder.Services.AddMemoryCache();
builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = "__Host-PandaAccountIdentityCsrf";
    options.Cookie.Path = "/";
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
});
AddBackend("account-shell", settings.ShellOrigin);
AddBackend("auth-admin", settings.AuthApiOrigin);
builder.Services.AddDataProtection().SetApplicationName("PandaAuth.AccountIdentityWorkspace.v1")
    .PersistKeysToFileSystem(new DirectoryInfo(settings.KeyDirectory));
builder.Services.AddAuthentication()
    .AddCookie(cookieScheme, options =>
    {
        options.Cookie.Name = "__Host-PandaAccountIdentity";
        options.Cookie.Path = "/";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.SlidingExpiration = false;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(15);
    })
    .AddOpenIdConnect(oidcScheme, options =>
    {
        options.Authority = settings.Issuer.AbsoluteUri;
        options.ClientId = PandaAuthAdminApi.ClientId;
        options.ClientSecret = settings.ClientSecret;
        options.SignInScheme = cookieScheme;
        options.CallbackPath = root + "/callback/login/pandaauth";
        options.UsePkce = true;
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = OpenIdConnectResponseMode.Query;
        options.PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable;
        options.MapInboundClaims = false;
        options.SaveTokens = true;
        options.Scope.Clear();
        options.Scope.Add("openid");
        options.Scope.Add("roles");
        options.Scope.Add(PandaAuthAdminApi.Scope);
        options.Events = new OpenIdConnectEvents
        {
            OnTicketReceived = async context =>
            {
                var shell = context.HttpContext.RequestServices.GetRequiredService<AccountShell>();
                var current = await shell.ReadAsync(context.HttpContext);
                if (!AccountShell.Matches(context.Properties, context.Principal, current.Binding))
                {
                    context.HandleResponse();
                    context.Response.StatusCode = current.Status == StatusCodes.Status503ServiceUnavailable
                        ? current.Status : StatusCodes.Status403Forbidden;
                    return;
                }

                var token = context.Properties?.GetTokenValue("access_token");
                var capability = await QueryAuthAsync(context.HttpContext, PandaAuthAdminApi.Session, token);
                if (capability.Status != StatusCodes.Status200OK)
                {
                    context.HandleResponse();
                    context.Response.StatusCode = capability.Status;
                    return;
                }

                // Recheck after the upstream call so a concurrently withdrawn shell cannot bind.
                var confirmed = await shell.ReadAsync(context.HttpContext);
                if (!AccountShell.Matches(context.Properties, context.Principal, confirmed.Binding))
                {
                    context.HandleResponse();
                    context.Response.StatusCode = confirmed.Status == StatusCodes.Status503ServiceUnavailable
                        ? confirmed.Status : StatusCodes.Status403Forbidden;
                }
            },
            OnRemoteFailure = context =>
            {
                context.HandleResponse();
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return Task.CompletedTask;
            },
        };
    });
builder.Services.AddOptions<CookieAuthenticationOptions>(cookieScheme)
    .Configure<IdentityTickets>((options, tickets) => options.SessionStore = tickets);

var app = builder.Build();
var forwarded = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedProto, ForwardLimit = 1 };
forwarded.KnownIPNetworks.Clear();
forwarded.KnownProxies.Clear();
forwarded.KnownProxies.Add(IPAddress.Loopback);
forwarded.KnownProxies.Add(IPAddress.IPv6Loopback);
app.UseForwardedHeaders(forwarded);
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    if (context.Request.Path.StartsWithSegments(cleanup))
    {
        var authorization = context.Request.Headers.Authorization;
        if (context.Connection.RemoteIpAddress is { } peer && IPAddress.IsLoopback(peer)
            && authorization.Count == 1 && authorization[0] is { } value && value.Length == cleanupAuthorization.Length
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(value), cleanupAuthorization))
            await next(context);
        else
            context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }
    if (!context.Request.IsHttps
        || !Uri.TryCreate($"https://{context.Request.Host}/", UriKind.Absolute, out var origin)
        || origin != settings.PublicOrigin)
    {
        context.Response.StatusCode = StatusCodes.Status421MisdirectedRequest;
        return;
    }
    await next(context);
});
app.UseAuthentication();
app.MapPost(cleanup + "/{instance}", (string instance, IdentityTickets tickets) =>
{
    if (instance.Length != 64 || !instance.All(char.IsAsciiHexDigitUpper)) return Results.BadRequest();
    tickets.RevokeShell(instance);
    return Results.NoContent();
});

var reads = new Dictionary<string, string>(StringComparer.Ordinal)
{
    ["session"] = PandaAuthAdminApi.Session,
    ["users"] = PandaAuthAdminApi.UsersV2,
    ["roles"] = PandaAuthAdminApi.Roles,
    ["clients"] = PandaAuthAdminApi.Clients,
    ["audit"] = PandaAuthAdminApi.AuditAdmin,
};

app.MapGet(root + "/challenge", async (HttpContext context, AccountShell shell) =>
{
    var lookup = await shell.ReadAsync(context);
    if (lookup.Binding is not { } binding) return Results.StatusCode(lookup.Status);
    await AccountShell.DiscardMismatchedTicketAsync(context, cookieScheme, binding);
    var section = context.Request.Query["section"];
    var landing = section.Count == 1 && section[0] is "users" or "roles" or "clients" or "audit"
        ? section[0] : "users";
    var state = new AuthenticationProperties { RedirectUri = root + "/" + landing + Program.PageQuery(context.Request, landing) };
    state.Items[AccountShell.SessionProperty] = binding.Session;
    state.Items[AccountShell.SubjectProperty] = binding.Subject;
    return Results.Challenge(state, [oidcScheme]);
});

app.MapGet(api + "/{section}", async (string section, HttpContext context, AccountShell shell) =>
{
    if (!reads.TryGetValue(section, out var upstream)) return Results.NotFound();
    var ticket = await context.AuthenticateAsync(cookieScheme);
    if (!ticket.Succeeded) return Results.Unauthorized();
    var lookup = await shell.ReadAsync(context);
    if (lookup.Binding is null) return Results.StatusCode(lookup.Status);
    if (!AccountShell.Matches(ticket.Properties, ticket.Principal, lookup.Binding))
    {
        // Only a read-only probe can restart OIDC after a same-user shell login.
        // Never carry an old workspace token or a pending write into the new session.
        if (section == "session" && AccountShell.SameActorNewLogin(ticket.Properties, ticket.Principal, lookup.Binding))
        {
            await context.SignOutAsync(cookieScheme);
            return Results.Unauthorized();
        }
        if (section == "session") app.Logger.LogWarning("Workspace session rejected before issuer check at shell binding");
        return Results.StatusCode(403);
    }
    var path = Program.ReadPath(context.Request, section, upstream, userSearchEnabled, out var filtered);
    if (path is null) return Results.BadRequest();
    var response = await QueryAuthAsync(context, path, ticket.Properties?.GetTokenValue("access_token"));
    if (section == "session" && response.Status is StatusCodes.Status401Unauthorized or StatusCodes.Status403Forbidden)
    {
        // A fixed-lifetime store ignores renewals. Retaining this handle would discard
        // the fresh bearer on the next successful OIDC callback.
        app.Logger.LogWarning("Workspace session rejected by issuer with status {Status}", response.Status);
        await context.SignOutAsync(cookieScheme);
    }
    if (response.Status != StatusCodes.Status200OK) return Results.StatusCode(response.Status);
    var confirmed = await shell.ReadAsync(context);
    if (confirmed.Binding is null) return Results.StatusCode(confirmed.Status);
    if (!AccountShell.Matches(ticket.Properties, ticket.Principal, confirmed.Binding))
    {
        if (section == "session") app.Logger.LogWarning("Workspace session rejected after issuer check at shell binding");
        return Results.StatusCode(403);
    }
    if (filtered) context.Response.Headers[Program.UserFilterHeader] = "applied";
    return Results.Bytes(response.Body!, "application/json");
});
if (settings.ActionChannelSecret is not null)
{
    app.MapGet(api + "/actions/csrf", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
        await actions.CsrfAsync(context, await context.AuthenticateAsync(cookieScheme), csrf));
    if (settings.CloudRoleOnly)
    {
        app.MapPost(api + "/actions/cloud-role", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.PrepareCloudRoleAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(128));
    }
    else if (settings.EmailActivationUsers)
    {
        app.MapPost(api + "/actions/users", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.CreateUserAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(2048));
    }
    else if (!settings.GrantsOnly)
    {
        if (settings.InlineRoles)
        {
            app.MapPost(api + "/actions/user-roles/preview", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
                await actions.PrepareAsync(context, await context.AuthenticateAsync(cookieScheme), csrf, preview: true))
                .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(8192));
            app.MapPost(api + "/actions/user-roles/confirm", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
                await actions.ConfirmRolesAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
                .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(512));
        }
        app.MapGet(api + "/actions/user-roles/{targetId}", async (string targetId, HttpContext context, HostedIdentityActions actions) =>
            await actions.ReadRolesAsync(targetId, context, await context.AuthenticateAsync(cookieScheme)));
        app.MapPost(api + "/actions/user-roles", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.PrepareAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(8192));
        app.MapPost(api + "/actions/client-secret", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.PrepareRotationAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(4096));
    }
    else
    {
        app.MapPost(api + "/actions/application-grant", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.PrepareGrantAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(4096));
    }
    if (!settings.EmailActivationUsers)
        app.MapPost(api + "/actions/complete", async (HttpContext context, HostedIdentityActions actions, IAntiforgery csrf) =>
            await actions.CompleteAsync(context, await context.AuthenticateAsync(cookieScheme), csrf))
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(1024));
}
app.MapGet(root + "/healthz", () => Results.Ok());
app.Run();

void AddBackend(string name, Uri origin)
{
    builder.Services.AddHttpClient(name, client =>
    {
        client.BaseAddress = origin;
        client.Timeout = TimeSpan.FromSeconds(5);
        client.MaxResponseContentBufferSize = 1024 * 1024;
    }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
}

static async Task<(int Status, byte[]? Body)> QueryAuthAsync(HttpContext context, string path, string? token)
{
    if (string.IsNullOrEmpty(token)) return (StatusCodes.Status401Unauthorized, null);
    using var request = new HttpRequestMessage(HttpMethod.Get, path);
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
    try
    {
        using var client = context.RequestServices.GetRequiredService<IHttpClientFactory>().CreateClient("auth-admin");
        using var response = await client.SendAsync(request, context.RequestAborted);
        return await Program.ReadAdminResponseAsync(request.RequestUri!, response, context.RequestAborted);
    }
    catch (HttpRequestException) { return (StatusCodes.Status503ServiceUnavailable, null); }
    catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
    { return (StatusCodes.Status503ServiceUnavailable, null); }
}

public partial class Program
{
    internal const string UserFilterHeader = "X-Panda-User-Filter";

    internal static string PageQuery(HttpRequest request, string? section) =>
        section is "users" or "roles" or "clients" or "audit" && request.Query["page"] is { Count: 1 } index
            && int.TryParse(index[0], out var page) && page is >= 1 and <= 10000
            ? "?page=" + page.ToString(System.Globalization.CultureInfo.InvariantCulture) : "";

    internal static string? ReadPath(HttpRequest request, string section, string upstream, bool userSearchEnabled,
        out bool filtered)
    {
        var path = upstream + PageQuery(request, section);
        // Keep search terms out of browser URLs and OIDC return paths. Only forward
        // the two supported fields to the existing issuer-side user search.
        filtered = request.Headers.TryGetValue(UserFilterHeader, out var filter);
        if (section == "users" && (request.Query.ContainsKey("query") || request.Query.ContainsKey("status")))
            return null;
        if (filtered)
        {
            if (!userSearchEnabled || section != "users" || filter.Count != 1 || filter[0] is not { Length: > 0 and <= 3072 } raw)
                return null;
            var terms = QueryHelpers.ParseQuery(raw);
            if (terms.Count == 0) return null;
            foreach (var (name, values) in terms)
            {
                if (values.Count != 1 || values[0] is not { } value) return null;
                if (name == "query" && value.Length <= 254 && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl))
                    path = QueryHelpers.AddQueryString(path, name, value.Trim());
                else if (name == "status" && value is "Active" or "Frozen" or "Deleted")
                    path = QueryHelpers.AddQueryString(path, name, value);
                else return null;
            }
        }
        return path;
    }

    internal static async Task<(int Status, byte[]? Body)> ReadAdminResponseAsync(
        Uri endpoint, HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            return ((int)response.StatusCode, null);
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json")
            return (StatusCodes.Status503ServiceUnavailable, null);
        // The workspace sets its own no-store. A successful user list must also have it at the issuer.
        if (endpoint.AbsolutePath == PandaAuthAdminApi.UsersV2 &&
            (!response.Headers.NonValidated.TryGetValues("Cache-Control", out var directives) ||
             !CacheControlHeaderValue.TryParse(directives.ToString(), out var policy) || !policy.NoStore))
            return (StatusCodes.Status503ServiceUnavailable, null);
        return (StatusCodes.Status200OK, await response.Content.ReadAsByteArrayAsync(cancellationToken));
    }
}
