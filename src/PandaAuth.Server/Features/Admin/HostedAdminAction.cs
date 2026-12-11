using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

public sealed record HostedAdminActionRequest(string Operation, string TargetId,
    string[]? Roles, string ShellSession, string ReturnState);

internal sealed record HostedAdminAction(Guid Id, string Operation, string TargetId,
    string[]? Roles, string Actor, string LoginSession, string ShellSession, string ReturnState)
{
    public Dictionary<string, string?>? GrantParameters => Roles is null
        ? null : new() { ["roles"] = string.Join(",", Roles) };
}

public sealed class HostedAdminActionTickets(IDataProtectionProvider provider, IConfiguration configuration)
{
    private readonly ITimeLimitedDataProtector protector = provider
        .CreateProtector("PandaAuth.HostedAdminAction.v1").ToTimeLimitedDataProtector();

    internal bool AdmitWorkspace(HttpContext context)
    {
        var expected = configuration["IdentityWorkspace:ActionChannelSecret"];
        var provided = context.Request.Headers["X-Panda-Identity-Workspace"];
        return expected is { Length: >= 43 and <= 128 }
            && context.Connection.RemoteIpAddress is { } ip && System.Net.IPAddress.IsLoopback(ip)
            && provided.Count == 1 && provided[0] is { } value && value.Length == expected.Length
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(value), Encoding.UTF8.GetBytes(expected));
    }

    internal HostedAdminAction? Freeze(ClaimsPrincipal actor, HostedAdminActionRequest request)
    {
        if (actor.FindFirstValue("sub") is not { Length: > 0 and <= 450 } subject
            || !Guid.TryParseExact(LoginSession(actor), "N", out var login)
            || request.TargetId is not { Length: > 0 and <= 450 }
            || request.TargetId != request.TargetId.Trim() || request.TargetId.Any(char.IsControl)
            || request.ShellSession is not { Length: 64 } || !request.ShellSession.All(char.IsAsciiHexDigitUpper)
            || request.ReturnState is not { Length: 43 }
            || request.ReturnState.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            return null;

        string[]? roles = null;
        if (request.Operation == MfaOperations.AdminUpdateRoles)
        {
            if (request.Roles is not { Length: <= 32 } || request.Roles.Any(role =>
                role is not { Length: > 0 and <= 120 } || role.Trim() != role
                || role.Contains(',') || role.Any(char.IsControl))
                || request.Roles.Distinct(StringComparer.OrdinalIgnoreCase).Count() != request.Roles.Length)
                return null;
            roles = request.Roles.Order(StringComparer.Ordinal).ToArray();
        }
        else if (request.Operation != MfaOperations.AdminRotateSecret || request.Roles is not null)
        {
            return null;
        }

        return new HostedAdminAction(Guid.Empty, request.Operation, request.TargetId,
            roles, subject, login.ToString("N"), request.ShellSession, request.ReturnState);
    }

    internal string Seal(HostedAdminAction action) =>
        protector.Protect(JsonSerializer.Serialize(action), TimeSpan.FromMinutes(5));

    internal HostedAdminAction? Read(ClaimsPrincipal browser, string? ticket) =>
        ReadFor(browser, browser.FindFirstValue(ClaimTypes.NameIdentifier), ticket);

    internal HostedAdminAction? ReadForWorkspace(ClaimsPrincipal actor, string? ticket) =>
        ReadFor(actor, actor.FindFirstValue("sub"), ticket);

    private HostedAdminAction? ReadFor(ClaimsPrincipal principal, string? subject, string? ticket)
    {
        if (configuration["IdentityWorkspace:ActionChannelSecret"] is not { Length: >= 43 and <= 128 }
            || principal.Identity?.IsAuthenticated != true || ticket is not { Length: > 0 and <= 16384 }
            || LoginSession(principal) is not { } login)
            return null;

        try
        {
            var action = JsonSerializer.Deserialize<HostedAdminAction>(protector.Unprotect(ticket));
            return action is not null && action.Id != Guid.Empty && action.LoginSession == login
                && action.Actor == subject ? action : null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static string? LoginSession(ClaimsPrincipal principal)
    {
        var sessions = principal.FindAll(PandaAuthClaims.SsoSessionId).Select(claim => claim.Value).ToArray();
        return sessions is [var session] ? session : null;
    }
}
