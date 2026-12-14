using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

internal readonly record struct ApplicationGrantState(bool Enabled, long Version);

// Persistence layer. Callers must independently authorize the actor and consume the MFA proof.
internal sealed class ApplicationGrantStore(PandaAuthDbContext db, TimeProvider clock)
{
    internal async Task<ApplicationGrantState> ReadAsync(string subject, string application, CancellationToken ct)
        => await db.ApplicationGrants.AsNoTracking()
            .Where(g => g.UserId == subject && g.ApplicationKey == application)
            .Select(g => new ApplicationGrantState(g.Enabled, g.Version)).SingleOrDefaultAsync(ct);

    internal async Task<Dictionary<string, long>> AdminVersionsAsync(string subject, CancellationToken ct) =>
        await db.ApplicationGrants.AsNoTracking()
            .Where(g => g.UserId == subject && g.Enabled && g.Version > 0 &&
                (g.ApplicationKey == ApplicationGrant.AccountAdmin || g.ApplicationKey == ApplicationGrant.IdentityAdmin))
            .ToDictionaryAsync(g => g.ApplicationKey, g => g.Version, ct);

    internal async Task<ApplicationGrantState?> ChangeAsync(string subject, string application, bool enabled,
        long expectedVersion, string actor, CancellationToken ct)
    {
        if (application is not (ApplicationGrant.AccountAdmin or ApplicationGrant.IdentityAdmin or ApplicationGrant.CloudConsole or ApplicationGrant.PandaMadeAdmin) ||
            string.IsNullOrWhiteSpace(actor) || string.IsNullOrWhiteSpace(subject) ||
            actor == subject || expectedVersion < 0)
            throw new ArgumentException("Invalid grant change.");

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, ct);
        await AccountSecurityTransaction.LockUserAsync(db, subject, ct);
        var target = await db.Users.AsNoTracking().Where(u => u.Id == subject)
            .Select(u => new { u.Status, u.EmailConfirmed, u.EmailActivationPending, u.Email, u.NormalizedEmail })
            .SingleOrDefaultAsync(ct);
        if (target is null || (enabled && (target.Status != UserStatus.Active || !target.EmailConfirmed ||
            target.EmailActivationPending || !AccountEmailLogin.ValidAddress(target.Email, target.NormalizedEmail))))
            return null;

        var grant = await db.ApplicationGrants.SingleOrDefaultAsync(
            g => g.UserId == subject && g.ApplicationKey == application, ct);
        var version = grant?.Version ?? 0;
        if ((grant?.Enabled ?? false) == enabled)
        {
            // An exact retry of the immediately preceding write must not add a second audit event.
            if (expectedVersion != version && !(expectedVersion == version - 1 &&
                    actor == (enabled ? grant?.GrantedBy : grant?.RevokedBy))) return null;
            await transaction.CommitAsync(ct);
            return new ApplicationGrantState(enabled, version);
        }
        if (version != expectedVersion) return null;
        if (grant is null)
        {
            grant = new ApplicationGrant { UserId = subject, ApplicationKey = application };
            db.ApplicationGrants.Add(grant);
        }
        var now = clock.GetUtcNow();
        grant.Change(enabled, actor, now);
        db.SecurityEvents.Add(new SecurityEvent
        {
            UserId = subject, ActorUserId = actor, CreatedAt = now,
            EventType = enabled ? "application.granted" : "application.revoked",
            TargetType = "application", TargetId = application,
            Metadata = JsonSerializer.Serialize(new { grant.Version, grant.Enabled })
        });
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new ApplicationGrantState(enabled, grant.Version);
    }
}
