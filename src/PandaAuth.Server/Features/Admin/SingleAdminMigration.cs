using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

// Only a trusted release adapter may provide the approved request and the independently
// measured deployment. No HTTP model binding or fallback to request data.
internal interface ISingleAdminRelease
{
    Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct);
}

internal sealed record SingleAdminBatch(string Owner, string Excluded, string ApprovedSha256,
    SingleAdminMigrationRequest.Deployment Live, byte[] Request, byte[] Baseline, string CurrentOperatorsJson);

internal sealed class SingleAdminMigration(PandaAuthDbContext db, IConfiguration config,
    ISingleAdminRelease release, MfaOperationGrantService proofs, TimeProvider clock, ILogger<SingleAdminMigration>? logger = null)
{
    private const string Completed = "application.migration.completed";
    private static readonly string[] Applications = [ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin];

    private bool Eligible(ClaimsPrincipal actor, string owner) =>
        AdminApiAuthorization.HasResource(actor) && AdminApiAuthorization.HasValidMfa(actor) &&
        actor.FindFirstValue("sub") == owner &&
        config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) &&
        config.GetValue<bool>("IdentityWorkspace:SingleAdminMigration") &&
        config.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly") &&
        !config.GetValue<bool>("IdentityWorkspace:GrantActionsOnly") &&
        AdminUsersController.MayManageGrants(config, owner) &&
        Applications.All(app => AdminUsersController.CanChangeGrant(config, actor, owner, app, true, 0));

    private async Task<bool> CurrentActorAsync(ClaimsPrincipal actor, string owner, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == owner, ct);
        return user is { Status: UserStatus.Active, Audience: AccountAudience.Platform, EmailConfirmed: true,
                EmailActivationPending: false } && AccountSecurityVersion.Matches(actor, user) &&
            AccountAdmission.MatchesPlatformVersion(user, actor);
    }

    private async Task<SingleAdminMigrationRequest.Scope?> CheckAsync(SingleAdminBatch batch,
        NpgsqlTransaction transaction, CancellationToken ct)
    {
        var operators = ApplicationGrantAuditCommand.Operators(batch.CurrentOperatorsJson);
        var subjects = await ApplicationGrantAuditCommand.ReadSubjectsAsync(
            (NpgsqlConnection)db.Database.GetDbConnection(), transaction, ct);
        return SingleAdminMigrationRequest.Match(batch.Request, batch.ApprovedSha256, batch.Live,
            batch.Baseline, batch.Owner, batch.Excluded, subjects.Count,
            ApplicationGrantAuditCommand.Compare(subjects, operators), clock.GetUtcNow());
    }

    internal async Task<string?> ReviewAsync(ClaimsPrincipal actor, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null) return null;
        if (await release.ReadApprovedAsync(ct) is not { } batch) return null;
        if (!Eligible(actor, batch.Owner))
        {
            logger?.LogWarning("Single admin review rejected at eligibility check");
            return null;
        }
        if (!await CurrentActorAsync(actor, batch.Owner, ct))
        {
            logger?.LogWarning("Single admin review rejected at current actor check");
            return null;
        }
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var scope = await CheckAsync(batch, (NpgsqlTransaction)tx.GetDbTransaction(), ct);
        await tx.CommitAsync(ct);
        if (scope is null) logger?.LogWarning("Single admin review rejected at scope check");
        return scope?.RequestSha256;
    }

    // Only after the issuer has verified the protected ticket, login session, CSRF and rate limits.
    internal async Task<(MfaGrantIssued? Issued, MfaGrantIssueError Error)> ConfirmAsync(
        HostedAdminAction action, string code, string password, CancellationToken ct)
    {
        if (!config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) ||
            action.Operation != MfaOperations.AdminMigrateOwnGrants || action.Actor != action.TargetId || action.Id == Guid.Empty ||
            action.MigrationDigest is not { Length: 64 } digest ||
            await release.ReadApprovedAsync(ct) is not { } batch ||
            batch.Owner != action.Actor || batch.ApprovedSha256 != digest)
            return (null, MfaGrantIssueError.UnknownOperation);
        return await proofs.IssueMigrationAsync(action.Actor, digest, action.Id, code, password, ct);
    }

    internal async Task<bool> ApplyAsync(ClaimsPrincipal actor, Guid proof, Guid hostedActionId, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null ||
            db.ChangeTracker.HasChanges() || proof == Guid.Empty || hostedActionId == Guid.Empty ||
            actor.FindAll(PandaAuthClaims.SsoSessionId).Select(c => c.Value).ToArray() is not [var login] ||
            !Guid.TryParseExact(login, "N", out var sid) || sid == Guid.Empty ||
            await release.ReadApprovedAsync(ct) is not { } batch || !Eligible(actor, batch.Owner)) return false;

        // Consume before the grant transaction so rollback cannot restore the operation proof.
        if (!await proofs.ConsumeMigrationAsync(batch.Owner, proof, batch.ApprovedSha256, hostedActionId, actor, ct))
            return false;

        await using var tx = await AccountSecurityTransaction.BeginAsync(db, ct);
        await db.Database.ExecuteSqlRawAsync(
            "SELECT pg_advisory_xact_lock(hashtext('account-single-admin-migration'))", ct);
        foreach (var id in new[] { batch.Owner, batch.Excluded }.Order(StringComparer.Ordinal))
            await AccountSecurityTransaction.LockUserAsync(db, id, ct);
        if (!await CurrentActorAsync(actor, batch.Owner, ct) ||
            await release.ReadApprovedAsync(ct) is not { } current ||
            current.ApprovedSha256 != batch.ApprovedSha256 || current.Owner != batch.Owner ||
            current.Excluded != batch.Excluded || !Eligible(actor, current.Owner)) return false;

        var transaction = (NpgsqlTransaction)db.Database.CurrentTransaction!.GetDbTransaction();
        if (transaction.IsolationLevel != System.Data.IsolationLevel.ReadCommitted) return false;
        var scope = await CheckAsync(current, transaction, ct);
        if (scope is null || await db.SecurityEvents.AsNoTracking().AnyAsync(e =>
                e.EventType == Completed && e.CorrelationId == scope.RequestId, ct)) return false;
        var now = clock.GetUtcNow();
        if (now.ToUnixTimeSeconds() >= scope.ExpiresAt) return false;
        foreach (var application in Applications)
        {
            var grant = new ApplicationGrant { UserId = current.Owner, ApplicationKey = application };
            grant.Change(true, current.Owner, now);
            db.ApplicationGrants.Add(grant);
            Audit("application.granted", "application", application,
                new { grant.Version, grant.Enabled, hostedActionId, scope.RequestSha256 });
        }
        Audit(Completed, "migration", scope.RequestId, new { hostedActionId, scope.RequestSha256, applications = Applications });
        await db.SaveChangesAsync(ct);
        if (await release.ReadApprovedAsync(ct) is not { } final ||
            final.ApprovedSha256 != scope.RequestSha256 || final.Live != current.Live ||
            final.Owner != current.Owner || final.Excluded != current.Excluded ||
            final.CurrentOperatorsJson != current.CurrentOperatorsJson ||
            !final.Baseline.AsSpan().SequenceEqual(current.Baseline) ||
            !Eligible(actor, current.Owner) ||
            !await SessionRevocationService.TryKeepLoginUntilCommitAsync(db, login, clock, ct) ||
            clock.GetUtcNow().ToUnixTimeSeconds() >= scope.ExpiresAt)
            return false;
        await tx.CommitAsync(ct);
        return true;

        void Audit(string eventType, string kind, string target, object metadata) =>
            db.SecurityEvents.Add(new SecurityEvent
            {
                EventType = eventType, UserId = current.Owner, ActorUserId = current.Owner,
                TargetType = kind, TargetId = target, CreatedAt = now, CorrelationId = scope.RequestId,
                Metadata = JsonSerializer.Serialize(metadata)
            });
    }
}
