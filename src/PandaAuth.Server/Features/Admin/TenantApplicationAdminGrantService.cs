using Microsoft.EntityFrameworkCore;
using Npgsql;
using PandaAuth.Server.Domain;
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

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, ct);
        // The account rows exist before the first grant. The stable lock order also
        // covers two tenant administrators granting access to one another.
        var accountIds = new[] { actor, target.Subject }.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        foreach (var id in accountIds)
            await AccountSecurityTransaction.LockUserAsync(db, id, ct);

        if (!await IsCurrentAdminAsync(actor, ct))
            return new(TenantApplicationAdminChangeStatus.Forbidden);

        if (!writesEnabled)
            return new(TenantApplicationAdminChangeStatus.Unavailable);

        var replay = await db.TenantApplicationAdminOperations.AsNoTracking().SingleOrDefaultAsync(
            row => row.Tenant == target.Tenant.Value && row.OperationId == operationId, ct);
        if (replay is not null)
            return replay.InstanceKey == target.InstanceKey && replay.Subject == target.Subject
                && replay.ActorSubject == actor && replay.Active == active
                && replay.Revision - 1 == request.ExpectedRevision
                ? new(TenantApplicationAdminChangeStatus.Applied, replay.State)
                : new(TenantApplicationAdminChangeStatus.Conflict);

        var latest = await LatestAsync(target, ct);
        var previousRevision = latest?.Revision ?? 0;
        if (previousRevision != request.ExpectedRevision)
            return new(TenantApplicationAdminChangeStatus.Conflict);

        var account = await db.Users.AsNoTracking().SingleOrDefaultAsync(user => user.Id == target.Subject, ct);
        if (account is null)
            return new(TenantApplicationAdminChangeStatus.NotFound);
        if (active && account.Status != UserStatus.Active)
            return new(TenantApplicationAdminChangeStatus.Ineligible);

        if (!await verifyProof(ct))
        {
            // Keep the one-use MFA challenge and its rejection audit consumed.
            await transaction.CommitAsync(ct);
            return new(TenantApplicationAdminChangeStatus.ProofRequired);
        }

        var qualification = active ? await getQualification(ct) : null;
        if (active && (qualification is null || qualification == Guid.Empty))
        {
            await transaction.CommitAsync(ct);
            return new(TenantApplicationAdminChangeStatus.Ineligible);
        }

        var operation = new TenantApplicationAdminOperation
        {
            Tenant = target.Tenant.Value,
            InstanceKey = target.InstanceKey,
            Subject = target.Subject,
            ActorSubject = actor,
            OperationId = operationId,
            Active = active,
            Revision = previousRevision + 1,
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
