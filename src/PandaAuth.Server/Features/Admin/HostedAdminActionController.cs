using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

public sealed record HostedAdminConfirmation(string TotpCode, string? CurrentPassword);
public sealed record HostedAdminRedemption(string Ticket, Guid Confirmation, string ShellSession);

public sealed class HostedAdminActionController(HostedAdminActionTickets tickets, MfaChallengeStore challenges,
    MfaOperationGrantService grants, UserService users, LoginRateLimiter rateLimiter,
    SecurityEventWriter audit, IAntiforgery antiforgery) : Controller
{
    private const string Prepared = "admin.hosted.prepared";
    private static string Confirmed(Guid id) => "admin.hosted.confirmed." + id.ToString("N");

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action")]
    public IActionResult Page()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        return View("Confirm");
    }

    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
        Policy = AdminApiAuthorization.PolicyName)]
    [HttpPost("~/admin-api/hosted-actions")]
    [RequestSizeLimit(8192)]
    public async Task<IActionResult> Prepare([FromBody] HostedAdminActionRequest? request, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitWorkspace(HttpContext)) return NotFound();
        if (request is null || tickets.Freeze(User, request) is not { } action) return BadRequest();
        var id = await challenges.CreateAsync(Prepared, action.Actor, [], TimeSpan.FromMinutes(5), ct);
        return Ok(new { ticket = tickets.Seal(action with { Id = id }) });
    }

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action/details")]
    public async Task<IActionResult> Details()
    {
        if (await BrowserActionAsync() is not { } action) return Unauthorized();

        return Ok(new
        {
            action.Operation,
            action.TargetId,
            action.Roles,
            passwordRequired = MfaOperations.RequiresPassword(action.Operation),
            csrf = antiforgery.GetAndStoreTokens(HttpContext).RequestToken,
        });
    }

    [AllowAnonymous]
    [HttpPost("~/account/security/admin-action/confirm")]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Confirm([FromBody] HostedAdminConfirmation? input, CancellationToken ct)
    {
        if (await BrowserActionAsync() is not { } action) return Unauthorized();
        if (!await antiforgery.IsRequestValidAsync(HttpContext) || input is not
            { TotpCode.Length: 6 } || !input.TotpCode.All(char.IsAsciiDigit) || input.CurrentPassword?.Length > 1024)
            return BadRequest();

        var user = await users.FindByIdAsync(action.Actor);
        if (user is not { Audience: AccountAudience.Platform, Status: UserStatus.Active, EmailConfirmed: true }
            || !(await users.GetRolesAsync(user)).Contains(PandaAuthRoles.Admin, StringComparer.OrdinalIgnoreCase))
            return StatusCode(403);
        using var ipLease = rateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var userLease = rateLimiter.AttemptMfaChallengeByUser(action.Actor);
        if (!ipLease.IsAcquired || !userLease.IsAcquired) return StatusCode(429);

        var prepared = await challenges.ConsumeAsync(action.Id, Prepared, action.Actor, ct);
        if (prepared is null) return StatusCode(409);
        var (issued, error) = await grants.IssueAsync(action.Actor, action.Operation, action.TargetId,
            action.GrantParameters, input.TotpCode, input.CurrentPassword, ct);
        if (issued is null) return MfaOperationGrantGate.IssueError(error);

        var expiry = prepared.ExpiresAt < issued.ExpiresAt ? prepared.ExpiresAt : issued.ExpiresAt;
        var confirmation = await challenges.TryCreateUntilAsync(Confirmed(action.Id), action.Actor,
            Encoding.ASCII.GetBytes(issued.GrantId.ToString("N")), expiry, ct);
        if (confirmation is null) return StatusCode(409);
        await audit.RecordAsync(new SecurityEventEntry("admin.hosted_action_confirmed", action.Actor, action.Actor,
            "mfa_grant", action.TargetId, MfaClaimTypes.Totp, new { action.Operation, action.Id },
            HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
            HttpContext.TraceIdentifier), ct);

        return Ok(new { location = $"https://account.pandacloud.cc/admin/identity/confirm#state={action.ReturnState}&confirmation={confirmation:N}" });
    }

    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
        Policy = AdminApiAuthorization.PolicyName)]
    [HttpPost("~/admin-api/hosted-actions/redeem")]
    [RequestSizeLimit(20000)]
    public async Task<IActionResult> Redeem([FromBody] HostedAdminRedemption? request, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitWorkspace(HttpContext)) return NotFound();
        if (request is null || tickets.ReadForWorkspace(User, request.Ticket) is not { } action
            || request.ShellSession != action.ShellSession)
            return StatusCode(403);

        var confirmed = await challenges.ConsumeAsync(request.Confirmation, Confirmed(action.Id), action.Actor, ct);
        return confirmed is not null && Guid.TryParseExact(Encoding.ASCII.GetString(confirmed.Value), "N", out var grant)
            ? Ok(new { grantId = grant, actionId = action.Id, action.Operation, action.TargetId, action.Roles })
            : StatusCode(409);
    }

    private async Task<HostedAdminAction?> BrowserActionAsync()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        var values = Request.Headers["X-Panda-Admin-Action"];
        if (values.Count != 1) return null;
        var browser = await HttpContext.AuthenticateAsync(LoginSessionService.Scheme);
        if (!browser.Succeeded || browser.Principal is null || tickets.Read(browser.Principal, values[0]) is not { } action)
            return null;
        HttpContext.User = browser.Principal;
        return action;
    }
}
