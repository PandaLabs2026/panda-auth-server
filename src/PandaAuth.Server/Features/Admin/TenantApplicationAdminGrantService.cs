using Microsoft.EntityFrameworkCore;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.ApplicationAccess;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

internal sealed record TenantApplicationAdminTarget(TenantId Tenant, string InstanceKey, string Subject);

internal enum TenantApplicationAdminChangeStatus
{
    Applied,
    Invalid,
    Forbidden,
    Conflict,
    QualificationChanged,
    ProofRequired,
    Ineligible,
    NotFound,
    Unavailable,
}

internal sealed record TenantApplicationAdminChangeResult(
    TenantApplicationAdminChangeStatus Status, TenantApplicationAdminState? State = null);

public sealed class TenantApplicationAdminGrantService(PandaAuthDbContext db, TimeProvider clock)
{
    private static readonly string NormalizedAdminRole = PandaAuthRoles.Admin.ToUpperInvariant();

    internal async Task<TenantApplicationAdminState> ReadAsync(
        TenantApplicationAdminTarget target, CancellationToken ct)
        => (await LatestAsync(target, ct))?.State ?? new(false, 0);

    internal async Task<AdminPageResult<TenantApplicationAdministrator>> ListAdministratorsAsync(
        TenantId tenant, string instanceKey, int page, int pageSize, CancellationToken ct)
    {
        var current = from row in CurrentAdministrators(tenant, instanceKey)
                      join user in db.Users.AsNoTracking() on row.Subject equals user.Id
                      select new { row.Subject, UserName = user.UserName ?? user.Id, row.Revision };
        var total = await current.CountAsync(ct);
        var items = await current.OrderBy(row => row.UserName).ThenBy(row => row.Subject)
            .Skip(PaginationOffset.Calculate(page, pageSize)).Take(pageSize)
            .Select(row => new TenantApplicationAdministrator(row.Subject, row.UserName, row.Revision)).ToListAsync(ct);
        return new(items, total, page, pageSize);
    }

    internal async Task<AdminPageResult<TenantApplicationAdministratorV2>> ListAdministratorsV2Async(
        TenantId tenant, string instanceKey, int page, int pageSize, CancellationToken ct)
    {
        var current = from row in CurrentAdministrators(tenant, instanceKey)
                      join user in db.Users.AsNoTracking() on row.Subject equals user.Id
                      select new
                      {
                          row.Subject,
                          DisplayName = db.UserProfiles.Where(profile => profile.UserId == user.Id)
                              .Select(profile => profile.DisplayName).FirstOrDefault(),
                          row.Revision,
                      };
        var total = await current.CountAsync(ct);
        var items = await current.OrderBy(row => row.DisplayName).ThenBy(row => row.Subject)
            .Skip(PaginationOffset.Calculate(page, pageSize)).Take(pageSize)
            .Select(row => new TenantApplicationAdministratorV2(row.Subject, row.DisplayName, row.Revision)).ToListAsync(ct);
        return new(items, total, page, pageSize);
    }

    private IQueryable<TenantApplicationAdminOperation> CurrentAdministrators(TenantId tenant, string instanceKey)
    {
        var history = ApplicationOperations(tenant, instanceKey);
        return history.Where(row => row.Active &&
            !history.Any(later => later.Subject == row.Subject && later.Revision > row.Revision));
    }

    internal async Task<AdminPageResult<TenantApplicationAdminAuditEntry>> ListOperationsAsync(
        TenantId tenant, string instanceKey, int page, int pageSize, CancellationToken ct)
    {
        var history = ApplicationOperations(tenant, instanceKey);
        var total = await history.CountAsync(ct);
        var items = await history.OrderByDescending(row => row.OccurredAt).ThenBy(row => row.Subject).ThenByDescending(row => row.Revision)
            .Skip(PaginationOffset.Calculate(page, pageSize)).Take(pageSize)
            .Select(row => new TenantApplicationAdminAuditEntry(row.Subject, row.ActorSubject, row.Active, row.Revision, row.OccurredAt))
            .ToListAsync(ct);
        return new(items, total, page, pageSize);
    }

    private IQueryable<TenantApplicationAdminOperation> ApplicationOperations(TenantId tenant, string instanceKey)
        => db.TenantApplicationAdminOperations.AsNoTracking()
            .Where(row => row.Tenant == tenant.Value && row.InstanceKey == instanceKey);

    internal Task<bool> IsAllowedAsync(TenantApplicationAdminTarget target, Guid qualificationId, CancellationToken ct)
        => db.TenantApplicationAdminOperations.AsNoTracking()
            .Where(row => row.Tenant == target.Tenant.Value && row.InstanceKey == target.InstanceKey && row.Subject == target.Subject)
            .OrderByDescending(row => row.Revision).Take(1)
            .AnyAsync(row => row.Active && row.QualificationId == qualificationId
                && db.Users.Any(user => user.Id == row.Subject && user.Status == UserStatus.Active), ct);

    internal async Task<TenantApplicationAdminChangeResult> ChangeAsync(
        TenantApplicationAdminTarget target,
        string actor,
        TenantApplicationAdminChange request,
        Func<CancellationToken, Task<bool>> verifyProof,
        Func<CancellationToken, Task<Guid?>> getQualification,
        CancellationToken ct, bool writesEnabled)
    {
        if (request is not { Active: { } active, ExpectedRevision: >= 0, OperationId: { } operationId }
            || request.ExpectedRevision == long.MaxValue || operationId == Guid.Empty)
            return new(TenantApplicationAdminChangeStatus.Invalid);
        if (request.ExpectedQualificationId is { } expected
            && (expected == Guid.Empty || !active || request.ExpectedRevision != 0))
            return new(TenantApplicationAdminChangeStatus.Invalid);

        Guid? qualification = null;
        var qualificationUnavailable = false;
        // The network request must not hold account locks. Inspect committed state before
        // calling Oasis, then repeat the checks under the account locks before any write.
        if (active)
        {
            var preflight = await InspectAsync(target, actor, active, request.ExpectedRevision.Value, operationId,
                request.ExpectedQualificationId, writesEnabled, ct);
            if (preflight is null)
            {
                try
                {
                    qualification = await getQualification(ct);
                }
                catch (TenantApplicationAdminQualificationUnavailableException)
                {
                    qualificationUnavailable = true;
                }
            }
            else if (preflight.Status is not (TenantApplicationAdminChangeStatus.Applied or TenantApplicationAdminChangeStatus.Conflict))
            {
                return preflight;
            }
        }

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, ct);
        // The account rows exist before the first grant. The stable lock order also
        // covers two tenant administrators granting access to one another.
        var accountIds = new[] { actor, target.Subject }.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        foreach (var id in accountIds)
            await AccountSecurityTransaction.LockUserAsync(db, id, ct);

        if (await InspectAsync(target, actor, active, request.ExpectedRevision.Value, operationId,
            request.ExpectedQualificationId, writesEnabled, ct) is { } stopped)
            return stopped;

        if (qualificationUnavailable)
            return new(TenantApplicationAdminChangeStatus.Unavailable);
        if (request.ExpectedQualificationId is { } expectedQualification && qualification != expectedQualification)
            return new(TenantApplicationAdminChangeStatus.QualificationChanged);
        if (active && (qualification is null || qualification == Guid.Empty))
            return new(TenantApplicationAdminChangeStatus.Ineligible);

        if (!await verifyProof(ct))
        {
            // Keep the one-use MFA challenge and its rejection audit consumed.
            await transaction.CommitAsync(ct);
            return new(TenantApplicationAdminChangeStatus.ProofRequired);
        }

        var operation = new TenantApplicationAdminOperation
        {
            Tenant = target.Tenant.Value,
            InstanceKey = target.InstanceKey,
            Subject = target.Subject,
            ActorSubject = actor,
            OperationId = operationId,
            Active = active,
            Revision = request.ExpectedRevision.Value + 1,
            QualificationId = qualification,
            OccurredAt = clock.GetUtcNow(),
        };
        db.TenantApplicationAdminOperations.Add(operation);
        try
        {
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }
        catch (DbUpdateException exception) when (
            exception.InnerException is PostgresException
            {
                SqlState: PostgresErrorCodes.UniqueViolation, TableName: TenantApplicationAdminOperation.TableName
            })
        {
            return new(TenantApplicationAdminChangeStatus.Conflict);
        }

        return new(TenantApplicationAdminChangeStatus.Applied, operation.State);
    }

    private async Task<TenantApplicationAdminChangeResult?> InspectAsync(TenantApplicationAdminTarget target,
        string actor, bool active, long expectedRevision, Guid operationId, Guid? expectedQualification,
        bool writesEnabled, CancellationToken ct)
    {
        if (!await IsCurrentAdminAsync(actor, ct))
            return new(TenantApplicationAdminChangeStatus.Forbidden);

        if (!writesEnabled)
            return new(TenantApplicationAdminChangeStatus.Unavailable);

        var replay = await db.TenantApplicationAdminOperations.AsNoTracking().SingleOrDefaultAsync(
            row => row.Tenant == target.Tenant.Value && row.OperationId == operationId, ct);
        if (replay is not null)
            return replay.InstanceKey == target.InstanceKey && replay.Subject == target.Subject
                && replay.ActorSubject == actor && replay.Active == active && replay.Revision - 1 == expectedRevision
                && (expectedQualification is null || expectedQualification == replay.QualificationId)
                ? new(TenantApplicationAdminChangeStatus.Applied, replay.State)
                : new(TenantApplicationAdminChangeStatus.Conflict);

        var latest = await LatestAsync(target, ct);
        if ((latest?.Revision ?? 0) != expectedRevision)
            return new(TenantApplicationAdminChangeStatus.Conflict);

        var account = await db.Users.AsNoTracking().SingleOrDefaultAsync(user => user.Id == target.Subject, ct);
        if (account is null)
            return new(TenantApplicationAdminChangeStatus.NotFound);
        if (active && account.Status != UserStatus.Active)
            return new(TenantApplicationAdminChangeStatus.Ineligible);

        return null;
    }

    private Task<TenantApplicationAdminOperation?> LatestAsync(TenantApplicationAdminTarget target, CancellationToken ct)
        => db.TenantApplicationAdminOperations.AsNoTracking()
            .Where(row => row.Tenant == target.Tenant.Value && row.InstanceKey == target.InstanceKey && row.Subject == target.Subject)
            .OrderByDescending(row => row.Revision)
            .FirstOrDefaultAsync(ct);

    internal Task<bool> AccountExistsAsync(string subject, CancellationToken ct)
        => db.Users.AnyAsync(user => user.Id == subject, ct);

    internal Task<bool> IsCurrentAdminAsync(string actor, CancellationToken ct)
        => (from user in db.Users
            join membership in db.UserRoles on user.Id equals membership.UserId
            join role in db.Roles on membership.RoleId equals role.Id
            where user.Id == actor && user.Status == UserStatus.Active && role.NormalizedName == NormalizedAdminRole
            select user.Id).AnyAsync(ct);
}
