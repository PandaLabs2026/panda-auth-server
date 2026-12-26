using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

// Only the protected issuer ticket carries this snapshot. The workspace never supplies a role list.
internal sealed record CloudRoleSnapshot(string RoleId, string Revision, string Version, long EventVersion, string[] Original);

internal sealed class HostedCloudRole(PandaAuthDbContext db, IConfiguration config, UserService users, TimeProvider clock,
    SessionRevocationService sessions, SessionSecurityService security, AdminAuditWriter audit,
    SecurityEventWriter events, MfaOperationGrantService proofs, ApplicationGrantValidation grants)
{
    private const string Role = "cloud-admin";
    internal static bool IsOperation(string operation) =>
        operation is MfaOperations.CloudSelfAdd or MfaOperations.CloudSelfRemove;

    internal async Task<CloudRoleSnapshot?> ReviewAsync(HostedAdminAction action, CancellationToken ct)
    {
        if (!IsOperation(action.Operation) || action.TargetId != action.Actor || action.Roles is not null ||
            action.Change is not null || await CurrentAsync(action.Actor, action.LoginSession, ct) is not { } snapshot ||
            snapshot.Original.Contains(Role) == (action.Operation == MfaOperations.CloudSelfAdd)) return null;
        return snapshot;
    }

    internal async Task<CloudRoleSnapshot?> CurrentAsync(string id, string login, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql() ||
            !config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) ||
            !config.GetValue<bool>("IdentityWorkspace:CloudRoleOnly") ||
            config["Auth:CloudAdminSubject"] != id ||
            config["IdentityWorkspace:CloudRoleId"] is not { Length: > 0 and <= 450 } roleId ||
            config["IdentityWorkspace:CloudRoleRevision"] is not { Length: > 0 and <= 64 } revision ||
            !await db.Roles.AnyAsync(r => r.Id == roleId && r.Name == Role && r.NormalizedName == "CLOUD-ADMIN", ct) ||
            await db.RoleClaims.AnyAsync(r => r.RoleId == roleId, ct)) return null;

        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user is not { Audience: AccountAudience.Platform, Status: UserStatus.Active, EmailConfirmed: true,
                EmailActivationPending: false } || string.IsNullOrEmpty(user.SecurityStamp) ||
            !await db.TotpFactors.AnyAsync(f => f.UserId == id && f.ConfirmedAt != null && f.RevokedAt == null, ct))
            return null;
        var roles = (await users.GetRolesAsync(user)).Order(StringComparer.Ordinal).ToArray();
        if (!roles.Contains(PandaUser.AdminRole))
            return null;
        var hash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, login);
        var active = await sessions.LiveSessionsAsync(id, login, ct);
        var current = active?.SingleOrDefault(s => s.SessionIdHash == hash);
        if (current is not { MfaMethod: MfaClaimTypes.Totp, MfaEventVersion: > 0, MfaVerifiedAt: long at } ||
            at > clock.GetUtcNow().ToUnixTimeSeconds()) return null;
        return new(roleId, revision, AccountSecurityVersion.From(user), current.MfaEventVersion.Value, roles);
    }

    internal async Task<bool> MatchesAsync(HostedAdminAction action, CancellationToken ct) =>
        action.Cloud is { } previous && await ReviewAsync(action, ct) is { } current &&
        previous.EventVersion == current.EventVersion && previous.Version == current.Version &&
        previous.Revision == current.Revision &&
        previous.RoleId == current.RoleId && previous.Original.SequenceEqual(current.Original);

    internal async Task<bool> ApplyAsync(ClaimsPrincipal actor, HostedAdminAction action, Guid proof,
        CloudRoleBrowser browser, CancellationToken ct)
    {
        var id = action.Actor;
        if (action.Cloud is not { } snapshot || !IsOperation(action.Operation) || action.Id == Guid.Empty ||
            !AdminApiAuthorization.HasResource(actor) ||
            !RecentMfaRequirement.HasValidMfa(actor, clock.GetUtcNow(), TimeSpan.FromHours(8)) ||
            !ApplicationGrantValidation.IdentityTicket(actor) || actor.FindFirstValue("sub") != id ||
            db.Database.CurrentTransaction is not null || db.ChangeTracker.HasChanges() ||
            !await proofs.ConsumeAsync(id, proof, action.Operation, id, action.GrantParameters, ct, actor)) return false;

        // Consume once outside the transaction. After taking the locks read a fresh user, not the proof lookup.
        db.ChangeTracker.Clear();
        await using var tx = await AccountSecurityTransaction.BeginAsync(db, ct);
        await AccountSecurityTransaction.LockUserAsync(db, id, ct);
        var hash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, action.LoginSession);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_account_browser_sessions WHERE \"SessionIdHash\" = {hash} FOR UPDATE", ct);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_application_grants WHERE \"UserId\" = {id} FOR UPDATE", ct);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM panda_roles WHERE \"Id\" = {snapshot.RoleId} FOR UPDATE", ct);
        if (!await MatchesAsync(action, ct) ||
            !await grants.ValidateAsync(id, PandaAuthAdminApi.ClientId, actor, null, ct) ||
            await users.FindByIdAsync(id) is not { } user || !AccountSecurityVersion.Matches(actor, user))
            return false;

        if (!await SessionRevocationService.TryKeepLoginUntilCommitAsync(db, action.LoginSession, clock, ct) ||
            !await browser.SameShellAsync(id, action.ShellSession, ct)) return false;

        var result = action.Operation == MfaOperations.CloudSelfAdd
            ? await users.AddToRoleAsync(user, Role) : await users.RemoveFromRoleAsync(user, Role);
        if (!result.Succeeded) return false;
        await security.RevokeUserAuthorizationsAsync(id, cancellationToken: ct);
        var detail = new { operationId = action.Id, action.Operation, from = snapshot.Original,
            to = await users.GetRolesAsync(user), method = MfaClaimTypes.Totp };
        await audit.RecordAsync(AdminAuditing.Entry(actor, AdminAuditAction.UserUpdateRoles, "user", id, detail, null), ct);
        await events.RecordAsync(new SecurityEventEntry("user.roles_changed", id, id, "user", id,
            MfaClaimTypes.Totp, detail, null, null, action.Id.ToString("N")), ct);
        if (!await SessionRevocationService.TryKeepLoginUntilCommitAsync(db, action.LoginSession, clock, ct))
            return false;
        await tx.CommitAsync(ct);
        return true;
    }
}
