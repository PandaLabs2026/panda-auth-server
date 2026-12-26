using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

public sealed record HostedAdminConfirmation(string TotpCode, string? CurrentPassword);
public sealed record HostedAdminRedemption(string Ticket, Guid Confirmation, string ShellSession);
// Supplied only by trusted request processing. A bearer, a prior confirmation and
// browser-supplied headers cannot establish which login is submitting now.
// Only a trusted, request-local bridge may supply this feature. A cached decision
// from before the management request cannot confirm the instance at the write.
internal sealed record CloudRoleBrowser(ClaimsPrincipal Login, Guid Confirmation,
    Func<string, string, CancellationToken, Task<bool>> SameShellAsync);
public sealed record HostedAdminRotation(string Ticket, string Rotation, string ShellSession);

public sealed class HostedAdminActionController(HostedAdminActionTickets tickets, MfaChallengeStore challenges,
    MfaOperationGrantService grants, UserService users, LoginRateLimiter rateLimiter,
    SecurityEventWriter audit, IAntiforgery antiforgery) : Controller
{
    private const string Prepared = "admin.hosted.prepared";
    private static string Confirmed(Guid id) => "admin.hosted.confirmed." + id.ToString("N");
    private static string RotationResult(Guid id) => "admin.hosted.rotation." + id.ToString("N");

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
    [HttpGet("~/admin-api/hosted-actions/cloud-role")]
    public async Task<IActionResult> CloudStatus(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitHostedOperations(HttpContext)) return NotFound();
        if (!tickets.CloudMode || !ApplicationGrantValidation.IdentityTicket(User) ||
            User.FindFirstValue("sub") is not { } owner ||
            User.FindAll(PandaAuthClaims.SsoSessionId).Select(c => c.Value).ToArray() is not [var login] ||
            !Guid.TryParseExact(login, "N", out _)) return StatusCode(403);
        var service = HttpContext.RequestServices.GetRequiredService<HostedCloudRole>();
        if (await service.CurrentAsync(owner, login, ct) is not { } snapshot) return StatusCode(403);
        var enabled = snapshot.Original.Contains("cloud-admin");
        return Ok(new { enabled });
    }

    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
        Policy = AdminApiAuthorization.PolicyName)]
    [HttpPost("~/admin-api/hosted-actions")]
    [RequestSizeLimit(8192)]
    public async Task<IActionResult> Prepare([FromBody] HostedAdminActionRequest? request, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitHostedOperations(HttpContext)) return NotFound();
        if (request is null || tickets.Freeze(User, request) is not { } action) return BadRequest();
        if (action.Operation == MfaOperations.AdminMigrateOwnGrants)
        {
            var migration = HttpContext.RequestServices.GetRequiredService<SingleAdminMigration>();
            if (await migration.ReviewAsync(User, ct) is not { } digest) return StatusCode(403);
            action = action with { MigrationDigest = digest };
        }
        if (HostedCloudRole.IsOperation(action.Operation))
        {
            var service = HttpContext.RequestServices.GetRequiredService<HostedCloudRole>();
            if (await service.ReviewAsync(action, ct) is not { } snapshot) return StatusCode(403);
            action = action with { Cloud = snapshot };
        }
        var id = await challenges.CreateAsync(Prepared, action.Actor, [], TimeSpan.FromMinutes(5), ct);
        var ticket = tickets.Seal(action with { Id = id });
        return action.Operation == MfaOperations.AdminMigrateOwnGrants || action.Cloud is not null
            ? Ok(new { ticket, actionId = id }) : Ok(new { ticket });
    }

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action/details")]
    public async Task<IActionResult> Details()
    {
        if (await BrowserActionAsync() is not { } action) return Unauthorized();

        // Self-service has no selectable target. The original action survives a lost receipt.
        if (HostedCloudRole.IsOperation(action.Operation))
            return Ok(new
            {
                action.Operation,
                actionId = action.Id,
                passwordRequired = MfaOperations.RequiresPassword(action.Operation),
                csrf = antiforgery.GetAndStoreTokens(HttpContext).RequestToken,
            });

        return Ok(new
        {
            action.Operation,
            action.TargetId,
            action.Roles,
            action.Change,
            action.MigrationDigest,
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

        using var ipLease = rateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var userLease = rateLimiter.AttemptMfaChallengeByUser(action.Actor);
        if (!ipLease.IsAcquired || !userLease.IsAcquired) return StatusCode(429);

        var prepared = await challenges.ConsumeAsync(action.Id, Prepared, action.Actor, ct);
        if (prepared is null) return StatusCode(409);
        var (issued, error) = action.Operation == MfaOperations.AdminMigrateOwnGrants
            ? await HttpContext.RequestServices.GetRequiredService<SingleAdminMigration>()
                .ConfirmAsync(action, input.TotpCode, input.CurrentPassword ?? "", ct)
            : action.Cloud is not null && action.GrantVersion is { } version
            ? await grants.IssueCloudRoleAsync(action.Actor, action.Operation, action.GrantParameters!,
                input.TotpCode, input.CurrentPassword ?? "", version, ct)
            : await grants.IssueAsync(action.Actor, action.Operation, action.TargetId,
                action.GrantParameters, input.TotpCode, input.CurrentPassword, ct, action.GrantVersion);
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
        if (!tickets.AdmitHostedOperations(HttpContext)) return NotFound();
        if (request is null || tickets.ReadForWorkspace(User, request.Ticket) is not { } action
            || request.ShellSession != action.ShellSession)
            return StatusCode(403);

        var current = HttpContext.Features.Get<CloudRoleBrowser>();
        if (HostedCloudRole.IsOperation(action.Operation) &&
            (current is null ||
             current.Confirmation != request.Confirmation ||
             tickets.Read(current.Login, request.Ticket)?.Id != action.Id))
            return StatusCode(403);

        var confirmed = await challenges.ConsumeAsync(request.Confirmation, Confirmed(action.Id), action.Actor, ct);
        if (confirmed is null || !Guid.TryParseExact(Encoding.ASCII.GetString(confirmed.Value), "N", out var grant))
            return StatusCode(409);
        if (action.Operation == MfaOperations.AdminMigrateOwnGrants)
        {
            var migration = HttpContext.RequestServices.GetRequiredService<SingleAdminMigration>();
            if (!await migration.ApplyAsync(User, grant, action.Id, ct)) return StatusCode(409);
            return Ok(new { actionId = action.Id, action.Operation, action.TargetId, migrated = true });
        }
        if (HostedCloudRole.IsOperation(action.Operation))
        {
            if (!await HttpContext.RequestServices.GetRequiredService<HostedCloudRole>()
                .ApplyAsync(User, action, grant, current!, ct)) return StatusCode(409);
            return Ok(new { actionId = action.Id, action.Operation, action.TargetId, cloudRoleChanged = true });
        }
        return action.Operation == MfaOperations.AdminRotateSecret
            ? Ok(new { rotation = tickets.SealRotationGrant(action, grant), actionId = action.Id, action.Operation, action.TargetId })
            : Ok(new { grantId = grant, actionId = action.Id, action.Operation, action.TargetId, action.Roles, action.Change });
    }

    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
        Policy = AdminApiAuthorization.PolicyName)]
    [HttpPost("~/admin-api/hosted-actions/rotate")]
    [RequestSizeLimit(20000)]
    public async Task<IActionResult> Rotate([FromBody] HostedAdminRotation? request,
        [FromServices] PandaAuthDbContext db, [FromServices] IOpenIddictApplicationManager applications,
        [FromServices] AdminAuditWriter adminAudit, [FromServices] ILogger<AdminClientsController> logger,
        [FromServices] ITokenRevoker tokenRevoker, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitHostedOperations(HttpContext)) return NotFound();
        if (request is null || tickets.ReadForWorkspace(User, request.Ticket) is not { Operation: MfaOperations.AdminRotateSecret } action
            || action.ShellSession != request.ShellSession || !tickets.ReadRotationGrant(action, request.Rotation, out var grant)
            || !await IsEligibleAdminAsync(action)) return StatusCode(403);
        if (!await grants.ConsumeAsync(action.Actor, grant, action.Operation, action.TargetId, null, ct, User)) return StatusCode(409);

        await using var change = await AccountSecurityTransaction.BeginAsync(db, ct);
        var response = await AdminClientsController.RotateAuthorizedAsync(this, applications, adminAudit, audit, logger,
            tokenRevoker, action.TargetId, ct);
        if (response is not OkObjectResult { Value: AdminRotateSecretResponse rotated }) return response;
        var id = await challenges.CreateAsync(RotationResult(action.Id), action.Actor,
            tickets.ProtectRotationSecret(action, rotated.ClientSecret), TimeSpan.FromMinutes(2), ct);
        var handle = tickets.SealRotationResult(action, id);
        await change.CommitAsync(ct);
        return Ok(new { location = "https://auth.pandacloud.cc/account/security/admin-action/rotation#result=" + handle });
    }

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action/rotation")]
    public IActionResult RotationPage()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        return View("Rotation");
    }

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action/rotation/details")]
    public async Task<IActionResult> RotationDetails()
    {
        if (await BrowserRotationAsync() is not { } result) return Unauthorized();
        return Ok(new { result.Action.TargetId, csrf = antiforgery.GetAndStoreTokens(HttpContext).RequestToken });
    }

    [AllowAnonymous]
    [HttpPost("~/account/security/admin-action/rotation/reveal")]
    public async Task<IActionResult> RevealRotation(CancellationToken ct)
    {
        if (await BrowserRotationAsync() is not { } result) return Unauthorized();
        if (!await antiforgery.IsRequestValidAsync(HttpContext)) return BadRequest();
        var stored = await challenges.ConsumeAsync(result.ResultId, RotationResult(result.Action.Id), result.Action.Actor, ct);
        if (stored is null) return StatusCode(409);
        return Ok(new { clientSecret = tickets.ReadRotationSecret(result.Action, stored.Value) });
    }

    private async Task<HostedRotationResult?> BrowserRotationAsync()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        var values = Request.Headers["X-Panda-Admin-Rotation"];
        if (values.Count != 1) return null;
        var browser = await BrowserSessionAsync();
        if (!browser.Succeeded || browser.Principal is null || tickets.ReadRotationResult(browser.Principal, values[0]) is not { } result
            || !await IsEligibleAdminAsync(result.Action)) return null;
        HttpContext.User = browser.Principal;
        return result;
    }

    private async Task<AuthenticateResult> BrowserSessionAsync()
    {
        if (!tickets.WorkspaceEnabled) return await HttpContext.AuthenticateAsync(LoginSessionService.Scheme);
        var sessions = HttpContext.RequestServices.GetRequiredService<LoginSessionService>();
        var (_, ticket) = await sessions.ForAuthorizationAsync(HttpContext, LoginSessionService.PublicScheme,
            PandaAuthAdminApi.ClientId, workspace: true);
        return ticket;
    }

    private async Task<bool> IsEligibleAdminAsync(HostedAdminAction action)
    {
        var user = await users.FindByIdAsync(action.Actor);
        if (user is not { Status: UserStatus.Active, EmailConfirmed: true } || user.EmailActivationPending ||
            (!tickets.WorkspaceEnabled && user.Audience != AccountAudience.Platform)) return false;

        // Recheck the version sealed at preparation, never substitute a later regrant.
        var source = new ClaimsIdentity();
        if (action.GrantVersion is not null)
            source.AddClaim(new Claim(ApplicationGrantValidation.VersionClaim, action.GrantVersion));
        var gate = HttpContext.RequestServices.GetRequiredService<ApplicationGrantValidation>();
        return await gate.ValidateAsync(action.Actor, PandaAuthAdminApi.ClientId, new ClaimsPrincipal(source),
                null, HttpContext.RequestAborted) &&
            (await users.GetRolesAsync(user)).Contains(PandaAuthRoles.Admin, StringComparer.OrdinalIgnoreCase);
    }

    private async Task<HostedAdminAction?> BrowserActionAsync()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        var values = Request.Headers["X-Panda-Admin-Action"];
        if (values.Count != 1) return null;
        var browser = await BrowserSessionAsync();
        if (!browser.Succeeded || browser.Principal is null || tickets.Read(browser.Principal, values[0]) is not { } action
            || !await IsEligibleAdminAsync(action))
            return null;
        if (HostedCloudRole.IsOperation(action.Operation) && !await HttpContext.RequestServices
            .GetRequiredService<HostedCloudRole>().MatchesAsync(action, HttpContext.RequestAborted)) return null;
        HttpContext.User = browser.Principal;
        return action;
    }
}
