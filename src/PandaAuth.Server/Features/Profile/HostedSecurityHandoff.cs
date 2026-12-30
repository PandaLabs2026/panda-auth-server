using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

public sealed class HostedSecurityHandoff(IDataProtectionProvider protection, IOptions<ProfileOptions> options)
{
    private readonly ITimeLimitedDataProtector protector = protection
        .CreateProtector("PandaAuth.HostedSecurityHandoff.v1").ToTimeLimitedDataProtector();

    private static readonly object BrowserBinding = new();

    internal async Task BindBrowserAsync(HttpContext context, RequestDelegate next)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        var values = context.Request.Headers[PandaAuthProfileApi.HostedSecurityTicketHeader];
        if (values.Count == 1)
        {
            string[] schemes = PublicSso.Includes(context.RequestServices?.GetService<IConfiguration>(), options.Value.HostedSecurityClientId)
                ? [PublicSso.Scheme] : [LoginSessionService.Scheme, LoginSessionService.PublicScheme];
            foreach (var scheme in schemes)
            {
                var session = await context.AuthenticateAsync(scheme);
                var principal = session.Principal;
                if (!session.Succeeded || principal?.FindFirstValue(ClaimTypes.NameIdentifier) is not { } subject ||
                    ReturnLocation(principal, subject, values[0]) is not { } location)
                    continue;
                context.User = principal;
                context.Items[BrowserBinding] = new BrowserSession(scheme, subject, location, SessionId(principal)!, session.Ticket!);
                await next(context);
                return;
            }
        }
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
    }

    internal static BrowserSession Current(HttpContext context) => (BrowserSession)context.Items[BrowserBinding]!;

    internal sealed record BrowserSession(string Scheme, string Subject, string Location, string Sid, AuthenticationTicket Ticket);

    internal static AuthenticationTicket BoundTicket(HttpContext context)
    {
        var session = Current(context);
        if (session is null || session.Scheme != session.Ticket.AuthenticationScheme ||
            session.Subject != context.User.FindFirstValue(ClaimTypes.NameIdentifier) ||
            session.Sid != SessionId(context.User) || session.Sid != SessionId(session.Ticket.Principal) ||
            session.Subject != session.Ticket.Principal.FindFirstValue(ClaimTypes.NameIdentifier))
            throw new InvalidOperationException("Hosted security session mismatch.");
        return session.Ticket;
    }

    internal HostedSecurityTicket? Issue(ClaimsPrincipal principal, string? state)
    {
        var clientId = options.Value.HostedSecurityClientId;
        if (ReturnUri() is not { } destination || string.IsNullOrWhiteSpace(clientId) ||
            principal.GetPresenters() is not { Length: 1 } presenters || presenters[0] != clientId ||
            ProfileAccess.ActorId(principal) is not { } subject || SessionId(principal) is not { } session ||
            state is not { Length: 43 } || state.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')))
            return null;

        var binding = new Binding(subject, session, clientId, state, destination.AbsoluteUri);
        return new(protector.Protect(JsonSerializer.Serialize(binding), TimeSpan.FromMinutes(10)));
    }

    private string? ReturnLocation(ClaimsPrincipal principal, string subject, string? ticket)
    {
        if (principal.Identity?.IsAuthenticated != true || ticket is not { Length: > 0 and <= 2048 } ||
            SessionId(principal) is not { } session || ReturnUri() is not { } destination)
            return null;

        try
        {
            var binding = JsonSerializer.Deserialize<Binding>(protector.Unprotect(ticket));
            if (binding is null || binding.Subject != subject || binding.Session != session ||
                binding.ClientId != options.Value.HostedSecurityClientId || binding.Destination != destination.AbsoluteUri)
                return null;
            return new UriBuilder(destination) { Fragment = "state=" + binding.State }.Uri.AbsoluteUri;
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private Uri? ReturnUri() =>
        Uri.TryCreate(options.Value.HostedSecurityReturnUri, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps && uri.Host.Length > 0 && uri.UserInfo.Length == 0
        && uri.AbsolutePath != "/" && uri.Query.Length == 0 && uri.Fragment.Length == 0 ? uri : null;

    private static string? SessionId(ClaimsPrincipal principal)
    {
        var values = principal.FindAll(PandaAuthClaims.SsoSessionId).Select(claim => claim.Value).ToArray();
        return values is [var value] && Guid.TryParseExact(value, "N", out _) ? value : null;
    }

    private sealed record Binding(string Subject, string Session, string ClientId, string State, string Destination);
}
