using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

// No production registration. An isolated host can supply one reviewed, claim-free role.
internal sealed record ReviewedRole(string Id, string Name, string Revision);
public sealed record InlineConfirmation(Guid OperationId, string ShellSession);

public sealed partial class AdminUsersController
{
    private const string InlinePurpose = "admin.roles.inline.v1";
    private sealed record Preview(string Ticket, string[] Original, ReviewedRole Policy, long Event, string TargetStamp);

    [HttpPost("~/admin-api/hosted-actions/roles/preview")]
    [RequestSizeLimit(8192)]
    public async Task<IActionResult> PreviewRoleChange([FromBody] HostedAdminActionRequest input, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        var services = HttpContext.RequestServices;
        var tickets = services.GetRequiredService<HostedAdminActionTickets>();
        if (!tickets.WorkspaceEnabled || !tickets.AdmitHostedOperations(HttpContext) ||
            services.GetService<ReviewedRole>() is not { } policy) return NotFound();
        if (input is null || input.Operation != MfaOperations.AdminUpdateRoles ||
            tickets.Freeze(User, input) is not { Roles: { } desired } action) return BadRequest();
        var target = await userManager.FindByIdAsync(action.TargetId);
        if (target is null) return NotFound();
        var original = (await userManager.GetRolesAsync(target)).Order(StringComparer.Ordinal).ToArray();
        if (original.SequenceEqual(desired)) return Conflict();
        if (!await PermittedAsync(action, target, original, policy, ct)) return Ok(new { mode = "hosted" });
        var session = await RecentEventAsync(action, ct);
        if (session is null) return Ok(new { mode = "stepUp" });
        var snapshot = new Preview(tickets.Seal(action with { Id = Guid.NewGuid() }), original, policy,
            session.Value, AccountSecurityVersion.From(target));
        var id = await services.GetRequiredService<MfaChallengeStore>().CreateAsync(InlinePurpose,
            action.Actor, JsonSerializer.SerializeToUtf8Bytes(snapshot), TimeSpan.FromMinutes(5), ct);
        return Ok(new { mode = "inline", operationId = id, added = desired.Except(original), removed = original.Except(desired) });
    }

    [HttpPost("~/admin-api/hosted-actions/roles/confirm")]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> ConfirmRoleChange([FromBody] InlineConfirmation input, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        var services = HttpContext.RequestServices;
        var tickets = services.GetRequiredService<HostedAdminActionTickets>();
        if (!tickets.WorkspaceEnabled || !tickets.AdmitHostedOperations(HttpContext) ||
            services.GetService<ReviewedRole>() is not { } policy) return NotFound();
        if (input is null || input.OperationId == Guid.Empty || User.FindFirstValue("sub") is not { } actor)
            return BadRequest();
        // Consume before the write transaction so stale or refused previews cannot be retried.
        var pending = await services.GetRequiredService<MfaChallengeStore>()
            .ConsumeAsync(input.OperationId, InlinePurpose, actor, ct);
        if (pending is null || JsonSerializer.Deserialize<Preview>(pending.Value) is not { } snapshot ||
            snapshot.Policy != policy || tickets.ReadForWorkspace(User, snapshot.Ticket) is not
                { Operation: MfaOperations.AdminUpdateRoles, Roles: { } desired } action ||
            action.ShellSession != input.ShellSession || action.Actor == action.TargetId) return Conflict();

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, ct);
        foreach (var id in new[] { actor, action.TargetId }.Order(StringComparer.Ordinal))
            await AccountSecurityTransaction.LockUserAsync(db, id, ct);
        var hash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, action.LoginSession);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_account_browser_sessions WHERE \"SessionIdHash\" = {hash} FOR UPDATE", ct);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_application_grants WHERE \"UserId\" = {actor} FOR UPDATE", ct);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_roles WHERE \"Id\" = {policy.Id} FOR UPDATE", ct);
        var target = await userManager.FindByIdAsync(action.TargetId);
        if (target is null || string.IsNullOrEmpty(target.SecurityStamp) ||
            AccountSecurityVersion.From(target) != snapshot.TargetStamp ||
            !(await userManager.GetRolesAsync(target)).Order(StringComparer.Ordinal).SequenceEqual(snapshot.Original) ||
            !await PermittedAsync(action, target, snapshot.Original, policy, ct)) return Conflict();
        if (await RecentEventAsync(action, ct) != snapshot.Event ||
            pending.ExpiresAt <= services.GetRequiredService<TimeProvider>().GetUtcNow()) return StatusCode(403);
        var result = await ApplyRolesAsync(action.TargetId, new AdminUserRolesRequest(desired), ct, input.OperationId);
        if (result is not OkObjectResult) return result;
        await transaction.CommitAsync(ct);
        return Ok(new { auditReference = input.OperationId });
    }

    private async Task<bool> PermittedAsync(HostedAdminAction action, PandaUser target, string[] original,
        ReviewedRole policy, CancellationToken ct)
    {
        // Allow only a single reviewed membership, never a combination or self-edit.
        if (target.Id == action.Actor || target.Audience != AccountAudience.Public ||
            target.Status != UserStatus.Active || string.IsNullOrEmpty(target.SecurityStamp) ||
            original.Length + action.Roles!.Length != 1 ||
            original.Concat(action.Roles).Single() != policy.Name ||
            policy.Name.ToLowerInvariant() is "admin" or "cloud-admin" or "oasis-admin-operator") return false;
        return await db.Roles.AnyAsync(r => r.Id == policy.Id && r.Name == policy.Name, ct)
            && !await db.RoleClaims.AnyAsync(r => r.RoleId == policy.Id, ct);
    }

    private Task<long?> RecentEventAsync(HostedAdminAction action, CancellationToken ct) =>
        RecentEventAsync(action.Actor, action.LoginSession, ct);

    private async Task<long?> RecentEventAsync(string actor, string login, CancellationToken ct)
    {
        var services = HttpContext.RequestServices;
        var user = await userManager.FindByIdAsync(actor);
        if (user?.Audience != AccountAudience.Public ||
            !await AdminApiAuthorization.CurrentActorAsync(user, User, userManager,
                services.GetRequiredService<AccountAdmission>(), ct) ||
            !await db.TotpFactors.AnyAsync(f => f.UserId == actor && f.ConfirmedAt != null && f.RevokedAt == null, ct))
            return null;
        var sessions = await services.GetRequiredService<SessionRevocationService>()
            .LiveSessionsAsync(actor, login, ct);
        var hash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, login);
        var current = sessions?.SingleOrDefault(s => s.SessionIdHash == hash);
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow().ToUnixTimeSeconds();
        return current is { MfaMethod: MfaClaimTypes.Totp, MfaVerifiedAt: long at, MfaEventVersion: > 0 }
            && at <= now && at >= now - 600 ? current.MfaEventVersion : null;
    }
}
