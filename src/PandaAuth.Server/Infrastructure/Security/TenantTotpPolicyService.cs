using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Security;

public sealed class TenantTotpPolicyService(
    PandaAuthDbContext db,
    IOptions<AuthOptions> options,
    SecurityEventWriter audit,
    TimeProvider clock)
{
    private const string NormalizedAdminRole = "ADMIN";
    // Stable, database-local advisory lock shared by account operations and the tenant policy transaction.
    private const long PolicyLock = 8097870545646464336L;

    internal async Task<AccountSecurityTransaction> BeginLoginDecisionAsync(CancellationToken cancellationToken)
    {
        var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        try
        {
            await LockForAccountOperationAsync(db, cancellationToken);
            return transaction;
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }

    internal async Task<TenantTotpPolicy> ReadAsync(CancellationToken cancellationToken)
    {
        if (!await HasPolicyTableAsync(db, cancellationToken))
        {
            if (string.IsNullOrEmpty(options.Value.TenantTotpDedicatedTenant))
                return new TenantTotpPolicy();
            throw new InvalidOperationException("Tenant TOTP policy migration is required.");
        }
        var state = await db.TenantTotpPolicies.AsNoTracking().SingleOrDefaultAsync(cancellationToken);
        if (state is null && !db.Database.IsRelational())
            return new TenantTotpPolicy();

        if (state is null || (state.Mode != TenantTotpMode.Legacy && ConfiguredTenant()?.Value != state.Tenant))
            throw new InvalidOperationException("Tenant TOTP policy does not match the configured instance.");

        return state;
    }

    internal async Task<(TenantTotpMode Mode, long Revision)> StateForAsync(string userId, CancellationToken cancellationToken)
    {
        var state = await ReadAsync(cancellationToken);
        return state.Mode == TenantTotpMode.Legacy || await IsAdminAsync(userId, cancellationToken)
            ? (TenantTotpMode.Legacy, 0)
            : (state.Mode, state.Revision);
    }

    internal Task<TenantTotpPolicy?> ActivateAsync(CancellationToken cancellationToken)
        => ChangeAsync(null, null, required: false, cancellationToken);

    internal Task<TenantTotpPolicy?> SetRequiredAsync(
        string actor, long expectedRevision, bool required, CancellationToken cancellationToken)
        => ChangeAsync(actor, expectedRevision, required, cancellationToken);

    private async Task<TenantTotpPolicy?> ChangeAsync(
        string? actor, long? expectedRevision, bool required, CancellationToken cancellationToken)
    {
        if (ConfiguredTenant() is not { } tenant || !db.Database.IsNpgsql())
            return null;

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock({PolicyLock})", cancellationToken);
        var state = await db.TenantTotpPolicies.SingleAsync(cancellationToken);
        var previousRevision = state.Revision;
        var previousMode = state.Mode;
        if (state.Mode != TenantTotpMode.Legacy && state.Tenant != tenant.Value)
            return null;

        if (expectedRevision is { } expected)
        {
            if (actor is null)
                return null;
            await AccountSecurityTransaction.LockUserAsync(db, actor, cancellationToken);
            if (!await IsAdminAsync(actor, cancellationToken)
                || !await db.Users.AnyAsync(user => user.Id == actor && user.Status == UserStatus.Active, cancellationToken)
                || !state.TrySetRequired(tenant, expected, required))
                return null;
        }
        else
        {
            state.TryActivate(tenant);
        }

        if (state.Revision == previousRevision)
            return state;

        var ordinaryUsers = db.Users.Where(user => !AdminIds(db).Contains(user.Id));
        var ordinaryIds = ordinaryUsers.Select(user => user.Id);
        var revokedFactors = 0;
        var revokedCodes = 0;
        if (state.Mode == TenantTotpMode.Disabled)
        {
            var now = clock.GetUtcNow();
            revokedFactors = await db.TotpFactors
                .Where(factor => factor.RevokedAt == null && ordinaryIds.Contains(factor.UserId))
                .ExecuteUpdateAsync(setters => setters.SetProperty(factor => factor.RevokedAt, now), cancellationToken);
            revokedCodes = await db.MfaRecoveryCodes
                .Where(code => ordinaryIds.Contains(code.UserId))
                .ExecuteDeleteAsync(cancellationToken);
        }

        var affectedUsers = await ordinaryUsers.ExecuteUpdateAsync(setters => setters
            .SetProperty(user => user.TwoFactorEnabled, false)
            .SetProperty(user => user.SecurityStamp, _ => Guid.NewGuid().ToString())
            .SetProperty(user => user.ConcurrencyStamp, _ => Guid.NewGuid().ToString()), cancellationToken);
        var revokedTokens = await db.Set<OpenIddictEntityFrameworkCoreToken>()
            .Where(token => token.Subject != null && ordinaryIds.Contains(token.Subject) && token.Status == Statuses.Valid)
            .ExecuteUpdateAsync(setters => setters.SetProperty(token => token.Status, Statuses.Revoked), cancellationToken);
        await db.Set<OpenIddictEntityFrameworkCoreAuthorization>()
            .Where(grant => grant.Subject != null && ordinaryIds.Contains(grant.Subject) && grant.Status == Statuses.Valid)
            .ExecuteUpdateAsync(setters => setters.SetProperty(grant => grant.Status, Statuses.Revoked), cancellationToken);

        await audit.RecordAsync(new SecurityEventEntry(
            "tenant.totp_policy_changed", null, actor, "tenant", tenant.Value,
            actor is null ? "deployment_activation" : MfaClaimTypes.Totp,
            new { previousMode = previousMode.ToString(), mode = state.Mode.ToString(), state.Revision, affectedUsers, revokedFactors, revokedCodes, revokedTokens },
            null, null, null), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return state;
    }

    internal static Task LockForAccountOperationAsync(PandaAuthDbContext db, CancellationToken cancellationToken)
        => db.Database.IsNpgsql()
            ? db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock_shared({PolicyLock})", cancellationToken)
            : Task.CompletedTask;

    internal static async Task<bool> IsDisabledForAsync(
        PandaAuthDbContext db, string userId, CancellationToken cancellationToken)
        => await IsDisabledAsync(db, cancellationToken)
            && !await AdminIds(db).AnyAsync(id => id == userId, cancellationToken);

    internal static async Task<bool> IsDisabledAsync(PandaAuthDbContext db, CancellationToken cancellationToken)
        => await HasPolicyTableAsync(db, cancellationToken)
            && await db.TenantTotpPolicies.AnyAsync(state => state.Mode == TenantTotpMode.Disabled, cancellationToken);

    private static async Task<bool> HasPolicyTableAsync(PandaAuthDbContext db, CancellationToken cancellationToken)
        => !db.Database.IsNpgsql() || await db.Database
            .SqlQueryRaw<bool>("""SELECT to_regclass('public.panda_tenant_totp_policy') IS NOT NULL AS "Value" """)
            .SingleAsync(cancellationToken);

    private TenantId? ConfiguredTenant()
        => TenantTotpPolicyScope.Resolve(options.Value, options.Value.TenantTotpDedicatedTenant);

    private Task<bool> IsAdminAsync(string userId, CancellationToken cancellationToken)
        => AdminIds(db).AnyAsync(id => id == userId, cancellationToken);

    private static IQueryable<string> AdminIds(PandaAuthDbContext db)
        => from membership in db.UserRoles
           join role in db.Roles on membership.RoleId equals role.Id
           where role.NormalizedName == NormalizedAdminRole
           select membership.UserId;
}
