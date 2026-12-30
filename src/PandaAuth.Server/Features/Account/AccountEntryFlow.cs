using System.Data.Common;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Account;

// Mode is a deployment decision. A client, query parameter or cookie cannot select SSO.
internal sealed record AccountEntryPolicy(string ClientId, string RedirectUri, string DisplayName, bool Shared, bool Email)
{
    private const string Key = "Auth:AccountEntry:";
    public string Home => new Uri(RedirectUri).GetLeftPart(UriPartial.Authority) + "/";

    internal static bool Selected(HttpContext context, string? client)
    {
        var config = context.RequestServices.GetService<IConfiguration>();
        return BrowserLogin.IsAccount(context.Request) && client == AccountEmailLogin.BambooWeb &&
            config?[Key + "Mode"] is not (null or "" or "Off");
    }

    internal static AccountEntryPolicy? Read(HttpContext context)
    {
        var config = context.RequestServices.GetRequiredService<IConfiguration>();
        var mode = config[Key + "Mode"];
        var client = config[Key + "ClientId"];
        var name = config[Key + "DisplayName"];
        var redirect = config[Key + "RedirectUri"];
        if (!Selected(context, client) || config["Auth:Issuer"] != "https://auth.pandacloud.cc/" ||
            mode is not ("Isolated" or "Shared") || string.IsNullOrWhiteSpace(name) || name.Length > 64 ||
            !Uri.TryCreate(redirect, UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps ||
            address.UserInfo.Length != 0 || address.Query.Length != 0 || address.Fragment.Length != 0)
            return null;
        var email = AccountEmailLogin.Required(config, client);
        if (mode == "Shared" && (!email || (!PublicSso.Includes(config, client) &&
            !context.RequestServices.GetRequiredService<LoginSessionService>().AccountSsoEnabled)))
            return null;
        return new(client!, redirect, name, mode == "Shared", email);
    }

    // UseAuthentication validates the default scheme before MVC. Remove the ambient
    // tickets before it can validate, renew or revoke them on an isolated request.
    public static void Isolate(HttpRequest request, IConfiguration configuration)
    {
        if (configuration[Key + "Mode"] != "Isolated" || !request.Host.Host.Equals("account.pandacloud.cc", StringComparison.OrdinalIgnoreCase) ||
            !(request.Path.StartsWithSegments("/account/entry") ||
              (request.Path == "/connect/authorize" && request.Query["client_id"] == AccountEmailLogin.BambooWeb))) return;
        var kept = request.Headers.Cookie.SelectMany(header =>
                (header ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            .Where(pair => !pair.StartsWith("PandaAuth.", StringComparison.OrdinalIgnoreCase));
        request.Headers.Cookie = string.Join("; ", kept);
    }
}

// Only the encrypted record contains protocol inputs. The view gets a projected model.
internal sealed class AccountEntryFlow
{
    internal const string Prefix = "__Host-PandaEntry-";
    internal const string Error = "/entry-error";
    public required AccountEntryPolicy Policy { get; init; }
    public required string ReturnUrl { get; init; }
    public required string Continuation { get; init; }
    public required string Path { get; set; }
    public string? Registration { get; set; }
    public Guid? Challenge { get; set; }
    public string? Address { get; set; }
    public string? Mfa { get; set; }
    public byte[]? Ticket { get; set; }
    public DateTimeOffset? SignedInUntil { get; set; }

    internal static AccountEntryFlow? Current(HttpContext context) =>
        context.Items.TryGetValue(typeof(AccountEntryFlow), out var flow) ? flow as AccountEntryFlow : null;

    internal static CookieOptions Options => new()
    {
        Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", MaxAge = AccountEntryStore.Lifetime
    };

    private static string Slot(string id) => Prefix + id[..16].ToLowerInvariant();
    internal static string[] Slots(HttpRequest request) => request.Cookies.Keys
        .Where(k => k.StartsWith(Prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToArray();

    internal static async Task<AccountEntryRecord?> ReadAsync(HttpContext context, string slot)
    {
        if (context.Request.Cookies[slot] is not { Length: 43 } value) return null;
        var id = AccountEntryStore.Hash(value);
        if (slot != Slot(id)) return null;
        return await context.RequestServices.GetRequiredService<AccountEntryStore>().ReadAsync(id, context.RequestAborted);
    }

    internal static void Headers(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers["Referrer-Policy"] = "no-referrer";
    }

    internal static bool StoreFailure(Exception error) =>
        error is DbException or DbUpdateException or TimeoutException or System.Security.Cryptography.CryptographicException;

    internal bool Valid(HttpContext context) =>
        Policy == AccountEntryPolicy.Read(context) && (Policy.Email
            ? EmailLoginContinuation.Read(context, Continuation) is { Audience: AccountAudience.Public } login &&
                login.ReturnUrl == ReturnUrl && login.ClientId == Policy.ClientId
            : PublicLoginContinuation.Read(context, Continuation) == ReturnUrl);

    internal static async Task<IActionResult> StartAsync(HttpContext context, OpenIddictRequest request,
        AccountEntryPolicy policy, string returnUrl, bool register)
    {
        Headers(context.Response);
        if (Slots(context.Request).Length != 0) return new LocalRedirectResult(Error);
        var continuation = policy.Email
            ? EmailLoginContinuation.Issue(context, returnUrl, AccountAudience.Public, policy.ClientId)
            : PublicLoginContinuation.Issue(context, returnUrl);
        var flow = new AccountEntryFlow
        {
            Policy = policy, ReturnUrl = returnUrl, Continuation = continuation,
            Path = register ? "/register" : "/login"
        };
        if (register)
        {
            var intent = new PublicRegistrationIntent(Guid.NewGuid(), policy.ClientId, request.Nonce!,
                PublicRegistrationController.HashState(request.State!), returnUrl, false,
                PublicSso.Includes(context.RequestServices.GetService<IConfiguration>(), policy.ClientId));
            flow.Registration = context.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector(PublicRegistrationController.IntentPurpose).ToTimeLimitedDataProtector()
                .Protect(JsonSerializer.Serialize(intent), AccountEntryStore.Lifetime);
        }
        try
        {
            var handle = await context.RequestServices.GetRequiredService<AccountEntryStore>().StartAsync(flow, context.RequestAborted);
            context.Response.Cookies.Append(Slot(AccountEntryStore.Hash(handle)), handle, Options);
            return new LocalRedirectResult(flow.Path);
        }
        catch (Exception error) when (StoreFailure(error)) { return new LocalRedirectResult(Error); }
    }

    internal void Complete(HttpContext context, ClaimsPrincipal principal, string scheme)
    {
        Ticket = TicketSerializer.Default.Serialize(new AuthenticationTicket(principal, scheme));
        SignedInUntil = context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow().AddMinutes(5);
        Path = "/connect/authorize";
        Registration = null;
        Address = null;
        Challenge = null;
        Mfa = null;
    }

    // Consume only the exact, revalidated authorization request. The existing
    // authorization endpoint still checks the subject, security version and grants.
    internal static async Task<AuthenticateResult?> ResumeAsync(HttpContext context, string returnUrl,
        AuthenticateResult ambient)
    {
        Headers(context.Response);
        var slots = Slots(context.Request);
        if (slots.Length == 0) return ambient;
        if (slots.Length != 1) return null;
        try
        {
            var store = context.RequestServices.GetRequiredService<AccountEntryStore>();
            if (await ReadAsync(context, slots[0]) is not { Busy: false } row ||
                store.Open<AccountEntryFlow>(row) is not { Ticket: { } data, SignedInUntil: { } until } flow ||
                flow.ReturnUrl != returnUrl || !flow.Valid(context) ||
                context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow() >= until ||
                TicketSerializer.Default.Deserialize(data) is not { } ticket ||
                ticket.AuthenticationScheme != (PublicSso.Includes(context.RequestServices.GetService<IConfiguration>(), flow.Policy.ClientId)
                    ? PublicSso.Scheme : LoginSessionService.PublicScheme)) return null;
            if (flow.Policy.Shared && (!ambient.Succeeded ||
                ambient.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId) != ticket.Principal.FindFirstValue(PandaAuthClaims.SsoSessionId)))
                return null;
            if (!await store.ConsumeAsync(row, context.RequestAborted)) return null;
            context.Response.Cookies.Delete(slots[0], Options);
            return flow.Policy.Shared ? ambient : AuthenticateResult.Success(ticket);
        }
        catch (Exception error) when (StoreFailure(error)) { return null; }
    }
}
