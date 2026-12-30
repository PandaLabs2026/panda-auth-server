using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.SessionState;

public sealed class SessionRevocationService(PandaAuthDbContext db, TimeProvider clock)
{
    private const int MaxSessionIdLength = 256;

    internal async Task RecordAsync(AccountBrowserSession session, CancellationToken cancellationToken)
    {
        if (db.Database.IsNpgsql())
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO panda_account_browser_sessions AS s
                    ("SessionIdHash", "UserId", "SecurityVersion", "PlatformVersion", "ExpiresAt",
                     "MfaMethod", "MfaVerifiedAt", "MfaEventVersion",
                     "FirstSignedInAt", "LastValidatedAt", "SystemCategory", "BrowserCategory")
                VALUES ({session.SessionIdHash}, {session.UserId}, {session.SecurityVersion}, {session.PlatformVersion}, {session.ExpiresAt},
                        {session.MfaMethod}, {session.MfaVerifiedAt}, {session.MfaEventVersion},
                        {session.FirstSignedInAt}, {session.LastValidatedAt}, {(int?)session.SystemCategory}, {(int?)session.BrowserCategory})
                ON CONFLICT ("SessionIdHash") DO UPDATE
                SET "ExpiresAt" = GREATEST(s."ExpiresAt", EXCLUDED."ExpiresAt"),
                    "MfaMethod" = COALESCE(EXCLUDED."MfaMethod", s."MfaMethod"),
                    "MfaVerifiedAt" = COALESCE(EXCLUDED."MfaVerifiedAt", s."MfaVerifiedAt"),
                    "MfaEventVersion" = CASE WHEN EXCLUDED."MfaEventVersion" IS NULL THEN s."MfaEventVersion"
                                             ELSE COALESCE(s."MfaEventVersion", 0) + 1 END
                WHERE s."UserId" = EXCLUDED."UserId" AND s."SecurityVersion" = EXCLUDED."SecurityVersion"
                """, cancellationToken);
            return;
        }
        var existing = await db.AccountBrowserSessions.FindAsync([session.SessionIdHash], cancellationToken);
        if (existing is null) db.AccountBrowserSessions.Add(session);
        else if (existing.UserId == session.UserId && existing.SecurityVersion == session.SecurityVersion)
        {
            if (existing.ExpiresAt < session.ExpiresAt) existing.ExpiresAt = session.ExpiresAt;
            if (session.MfaEventVersion is not null)
            {
                existing.MfaMethod = session.MfaMethod;
                existing.MfaVerifiedAt = session.MfaVerifiedAt;
                existing.MfaEventVersion = (existing.MfaEventVersion ?? 0) + 1;
            }
        }
        await db.SaveChangesAsync(cancellationToken);
    }

    internal Task RecordValidationAsync(string sid, string userId, CancellationToken cancellationToken)
    {
        // Minute precision in the directory. Do not update a legacy row or move its clock backwards.
        var now = clock.GetUtcNow();
        var minute = now.AddTicks(-(now.Ticks % TimeSpan.TicksPerMinute));
        var hash = HashSessionId(PandaAuthSessionApi.SsoPartition, sid);
        return db.AccountBrowserSessions.Where(s => s.SessionIdHash == hash && s.UserId == userId &&
                s.FirstSignedInAt != null && s.LastValidatedAt < minute && s.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters.SetProperty(s => s.LastValidatedAt, now), cancellationToken);
    }

    public async Task<bool> IsRevokedAsync(string clientId, string sessionId, CancellationToken cancellationToken)
    {
        var retention = GetRetention(clientId);
        var hash = HashSessionId(clientId, sessionId);
        var record = await db.SessionRevocations.FindAsync([clientId, hash], cancellationToken);
        return record is not null && record.ExpiresAt > clock.GetUtcNow() && retention > TimeSpan.Zero;
    }

    // A machine can only attest to its own login family. A public web login
    // may belong to a platform-capable account, so audience alone is insufficient.
    internal async Task<bool> IsPublicSessionAsync(string sid, CancellationToken ct)
    {
        var hash = HashSessionId(PandaAuthSessionApi.SsoPartition, sid);
        var now = clock.GetUtcNow();
        var row = await (from session in db.AccountBrowserSessions.AsNoTracking()
                         join account in db.Users.AsNoTracking() on session.UserId equals account.Id
                         where session.SessionIdHash == hash && session.PlatformVersion == null && session.ExpiresAt > now
                            && account.Status == UserStatus.Active && account.EmailConfirmed && !account.EmailActivationPending
                         select new { session.SecurityVersion, User = account }).SingleOrDefaultAsync(ct);
        return row is not null && !string.IsNullOrEmpty(row.User.SecurityStamp) &&
            row.SecurityVersion == AccountSecurityVersion.ForSession(row.User, publicSso: true);
    }

    internal async Task<List<AccountBrowserSession>?> LiveSessionsAsync(
        string subject, string sid, CancellationToken cancellationToken, bool publicSso = false)
    {
        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == subject, cancellationToken);
        if (user is not { Status: UserStatus.Active } || string.IsNullOrEmpty(user.SecurityStamp)) return null;
        if (publicSso && (!user.EmailConfirmed || user.EmailActivationPending)) return null;
        var version = AccountSecurityVersion.ForSession(user, publicSso);
        var now = clock.GetUtcNow();
        var sessions = await db.AccountBrowserSessions.AsNoTracking()
            .Where(s => s.UserId == subject && s.SecurityVersion == version && s.ExpiresAt > now &&
                (s.PlatformVersion == null || (!publicSso && user.Audience == AccountAudience.Platform &&
                    s.PlatformVersion == user.PlatformAccessVersion)) &&
                !db.SessionRevocations.Any(r => r.ClientId == PandaAuthSessionApi.SsoPartition &&
                    r.SessionIdHash == s.SessionIdHash && r.ExpiresAt > now))
            .OrderByDescending(s => s.ExpiresAt).ThenBy(s => s.SessionIdHash)
            .ToListAsync(cancellationToken);
        var current = HashSessionId(PandaAuthSessionApi.SsoPartition, sid);
        return sessions.Any(s => s.SessionIdHash == current) ? sessions : null;
    }

    internal static BrowserSessionEntry Describe(AccountBrowserSession session, string sid)
    {
        var selector = HMACSHA256.HashData(Encoding.UTF8.GetBytes(sid), Encoding.UTF8.GetBytes(session.SessionIdHash));
        return new(Convert.ToHexString(selector),
            session.SessionIdHash == HashSessionId(PandaAuthSessionApi.SsoPartition, sid), session.ExpiresAt)
        {
            Details = session.FirstSignedInAt is { } first && session.LastValidatedAt is { } last
                ? new(first, last, session.SystemCategory, session.BrowserCategory) : null
        };
    }

    internal async Task<bool?> RevokeOthersAsync(string subject, string sid, string target, CancellationToken cancellationToken,
        bool publicSso = false)
    {
        // A machine request for one device must never expand into a live bulk selection.
        if (target == PandaAuthSessionApi.AllOtherSessions) return null;
        var live = await LiveSessionsAsync(subject, sid, cancellationToken, publicSso);
        if (live is null) return null;
        var selected = live.SingleOrDefault(s =>
        {
            var entry = Describe(s, sid);
            return !entry.Current && target == entry.Selector;
        });
        if (selected is null) return false;
        await RevokeHashesAsync(PandaAuthSessionApi.SsoPartition, [selected.SessionIdHash], cancellationToken);
        return true;
    }

    // Only for the hosted reauthentication flow. Never trust a caller-supplied wildcard.
    internal async Task<bool> RevokeConfirmedOthersAsync(string subject, string sid,
        IReadOnlyCollection<string> expected, CancellationToken ct, bool publicSso = false)
    {
        if (expected.Count == 0) return false;
        var live = await LiveSessionsAsync(subject, sid, ct, publicSso);
        if (live is null || live.Count != expected.Count + 1) return false;
        var selectors = expected.ToHashSet(StringComparer.Ordinal);
        var hashes = new List<string>(expected.Count);
        foreach (var session in live)
        {
            var entry = Describe(session, sid);
            if (entry.Current) continue;
            if (!selectors.Remove(entry.Selector)) return false;
            hashes.Add(session.SessionIdHash);
        }
        if (selectors.Count != 0) return false;
        // One PostgreSQL write for exactly the matched hashes, even if another login races the write.
        await RevokeHashesAsync(PandaAuthSessionApi.SsoPartition, hashes.ToArray(), ct);
        return true;
    }

    // A login may have no row before its first logout. Serialize on the same hash as the
    // revocation upsert, then read in a new READ COMMITTED statement through commit.
    internal static async Task<bool> TryKeepLoginUntilCommitAsync(PandaAuthDbContext db, string sid,
        TimeProvider clock, CancellationToken ct)
    {
        var hash = HashSessionId(PandaAuthSessionApi.SsoPartition, sid);
        if (!await db.Database.SqlQuery<bool>($"""
            SELECT pg_try_advisory_xact_lock(hashtextextended({hash}, 0)) AS "Value"
            """).SingleAsync(ct)) return false;

        var now = clock.GetUtcNow();
        return !await db.SessionRevocations.AsNoTracking().AnyAsync(r =>
            r.ClientId == PandaAuthSessionApi.SsoPartition && r.SessionIdHash == hash && r.ExpiresAt > now, ct);
    }

    public Task RevokeAsync(string clientId, string sessionId, CancellationToken cancellationToken) =>
        RevokeHashesAsync(clientId, [HashSessionId(clientId, sessionId)], cancellationToken);

    private async Task RevokeHashesAsync(string clientId, string[] hashes, CancellationToken cancellationToken)
    {
        var retention = GetRetention(clientId);
        var expiresAt = clock.GetUtcNow().Add(retention);
        if (db.Database.IsNpgsql())
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                WITH targets AS MATERIALIZED (
                    SELECT h, pg_advisory_xact_lock(hashtextextended(h, 0))
                    FROM unnest({hashes}) AS selected(h) ORDER BY h
                )
                INSERT INTO panda_session_revocations ("ClientId", "SessionIdHash", "ExpiresAt")
                SELECT {clientId}, h, {expiresAt} FROM targets ORDER BY h
                ON CONFLICT ("ClientId", "SessionIdHash") DO UPDATE
                SET "ExpiresAt" = GREATEST(panda_session_revocations."ExpiresAt", EXCLUDED."ExpiresAt")
                """, cancellationToken);
            return;
        }
        foreach (var hash in hashes)
        {
            var record = await db.SessionRevocations.FindAsync([clientId, hash], cancellationToken);
            if (record is null)
            {
                db.SessionRevocations.Add(new SessionRevocation
                {
                    ClientId = clientId,
                    SessionIdHash = hash,
                    ExpiresAt = expiresAt,
                });
            }
            else if (record.ExpiresAt < expiresAt)
            {
                record.ExpiresAt = expiresAt;
            }
        }
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task<int> DeleteExpiredBatchAsync(CancellationToken cancellationToken)
    {
        var expired = await db.SessionRevocations
            .Where(item => item.ExpiresAt <= clock.GetUtcNow())
            .OrderBy(item => item.ExpiresAt)
            .Take(500)
            .ToListAsync(cancellationToken);
        if (expired.Count == 0) return 0;

        db.SessionRevocations.RemoveRange(expired);
        await db.SaveChangesAsync(cancellationToken);
        return expired.Count;
    }

    public static string HashSessionId(string clientId, string sessionId)
    {
        _ = GetRetention(clientId);
        if (string.IsNullOrWhiteSpace(sessionId) || sessionId.Length > MaxSessionIdLength)
        {
            throw new ArgumentException("A valid session identifier is required.", nameof(sessionId));
        }

        var bytes = Encoding.UTF8.GetBytes($"{clientId}\0{sessionId}");
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    private static TimeSpan GetRetention(string clientId) => clientId switch
    {
        PandaAuthSessionApi.SsoPartition => PandaAuthSessionApi.SsoRevocationLifetime,
        PandaAuthSessionApi.AdminClientId => PandaAuthSessionApi.AdminAbsoluteLifetime,
        PandaAuthSessionApi.MeClientId or PandaAuthSessionApi.PublicMeClientId or
            PublicWebClientRegistrationCommand.AccountSessionClient => PandaAuthSessionApi.MeAbsoluteLifetime,
        _ => throw new ArgumentException("The client is not authorized for session revocation.", nameof(clientId)),
    };
}
