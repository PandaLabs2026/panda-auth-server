using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

public sealed class ProfileOperationException(string code, int statusCode) : Exception(code)
{
    public string Code { get; } = code;
    public int StatusCode { get; } = statusCode;
}

/// <summary>Private profile transactions. Actor IDs come from validated delegated identity, never request DTOs.</summary>
public sealed class SelfProfileService(PandaAuthDbContext db, SecurityEventWriter audit, TimeProvider clock)
{
    public async Task<SelfProfileDto> ReadAsync(string actorId, CancellationToken ct = default,
        bool includePendingVerification = false)
    {
        var now = clock.GetUtcNow();
        var row = await (
            from user in db.Users.AsNoTracking()
            where user.Id == actorId && user.Status == UserStatus.Active
            join profile in db.UserProfiles.AsNoTracking() on user.Id equals profile.UserId into profiles
            from profile in profiles.DefaultIfEmpty()
            select new
            {
                Profile = profile,
                Number = user.Audience == AccountAudience.Public
                    ? db.PublicAccountNumbers.Where(number => number.UserId == user.Id)
                        .Select(number => (Guid?)number.Number).FirstOrDefault()
                    : null,
                HasAvatar = db.ProfileAvatars.Any(a => a.UserId == user.Id),
                Pending = includePendingVerification && profile != null
                    && profile.ContactEmailState == ProfileContactEmailState.Pending
                    ? db.ProfileContactChallenges.AsNoTracking()
                        .Where(c => c.UserId == user.Id && c.Address == profile.ContactEmail
                            && c.ExpectedRevision == profile.Revision && c.State == ProfileContactChallengeState.Delivered
                            && c.ExpiresAt > now && c.FailedAttempts < 5)
                        .OrderByDescending(c => c.CreatedAt).ThenBy(c => c.Id)
                        .Select(c => new PendingContactVerificationDto(c.Id, c.ExpiresAt)).FirstOrDefault()
                    : null,
            }
        ).SingleOrDefaultAsync(ct);
        if (row is null) throw Denied();
        var result = Projection(row.Profile, row.HasAvatar) with
        {
            AccountNumber = row.Number is { } number && number != Guid.Empty ? $"PA-{number:N}" : null,
        };
        return row.Pending is null ? result
            : result with { ContactEmail = result.ContactEmail with { PendingVerification = row.Pending } };
    }

    public async Task<SelfProfileDto> PatchAsync(string actorId, string expectedRevision,
        ProfileTextPatch patch, string correlationId, CancellationToken ct = default)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var audience = await LockActorAsync(actorId, ct);
        var write = await ReadWriteAsync(actorId, expectedRevision, ct);
        var profile = write.Profile;
        if (patch.HasDisplayName)
            profile.DisplayName = audience == AccountAudience.Public
                ? SelfProfileInput.NormalizePublicDisplayName(patch.DisplayName!)
                : SelfProfileInput.NormalizeDisplayName(patch.DisplayName!);
        if (patch.HasBiography) profile.Biography = patch.Biography;
        await PersistWriteAsync(write, ct);
        var fields = new List<string>();
        if (patch.HasDisplayName) fields.Add("displayName");
        if (patch.HasBiography) fields.Add("biography");
        await audit.RecordAsync(new SecurityEventEntry("profile.fields.updated", actorId, actorId,
            "profile", null, null, new { fields, revision = ETag(profile), outcome = "success" },
            null, null, correlationId), ct);
        var result = await ReadAsync(actorId, ct);
        await transaction.CommitAsync(ct);
        return result;
    }

    internal async Task<string?> ReadTimeZoneAsync(string actorId, CancellationToken ct)
    {
        var result = await (
            from user in db.Users.AsNoTracking()
            where user.Id == actorId && user.Status == UserStatus.Active && user.Audience == AccountAudience.Public
            join zone in db.PublicAccountTimeZones.AsNoTracking() on user.Id equals zone.UserId into zones
            from zone in zones.DefaultIfEmpty()
            select new { TimeZone = zone == null ? null : zone.TimeZoneId }
        ).SingleOrDefaultAsync(ct);
        if (result is null) throw Denied();
        return result.TimeZone;
    }

    internal async Task WriteTimeZoneAsync(string actorId, string? zone, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await LockActorAsync(actorId, ct) != AccountAudience.Public) throw Denied();
        var existing = await db.PublicAccountTimeZones.SingleOrDefaultAsync(row => row.UserId == actorId, ct);
        if (zone is null)
        {
            if (existing is not null) db.PublicAccountTimeZones.Remove(existing);
        }
        else if (existing is null)
            db.PublicAccountTimeZones.Add(new PublicAccountTimeZone { UserId = actorId, TimeZoneId = zone });
        else
            existing.TimeZoneId = zone;
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    internal async Task<string?> ReadLanguageAsync(string actorId, CancellationToken ct)
    {
        var result = await (
            from user in db.Users.AsNoTracking()
            where user.Id == actorId && user.Status == UserStatus.Active && user.Audience == AccountAudience.Public
            join preference in db.PublicAccountPreferences.AsNoTracking() on user.Id equals preference.UserId into preferences
            from preference in preferences.DefaultIfEmpty()
            select new { Language = preference == null ? null : preference.Language }
        ).SingleOrDefaultAsync(ct);
        if (result is null) throw Denied();
        return result.Language;
    }

    internal async Task WriteLanguageAsync(string actorId, string language, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await LockActorAsync(actorId, ct) != AccountAudience.Public) throw Denied();
        var changed = await db.PublicAccountPreferences.Where(preference => preference.UserId == actorId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(preference => preference.Language, language), ct);
        if (changed == 0)
        {
            db.PublicAccountPreferences.Add(new PublicAccountPreferences { UserId = actorId, Language = language });
            await db.SaveChangesAsync(ct);
        }
        await transaction.CommitAsync(ct);
    }

    internal sealed record Write(UserProfile Profile, string? PreviousRevision);

    internal async Task<AccountAudience> LockActorAsync(string actorId, CancellationToken ct)
    {
        var actor = await db.Users.FromSqlInterpolated($"""
            SELECT * FROM panda_users WHERE "Id" = {actorId} FOR UPDATE
            """).AsNoTracking().SingleOrDefaultAsync(ct);
        if (actor?.Status != UserStatus.Active) throw Denied();
        return actor.Audience;
    }

    // Caller owns a transaction. All profile mutators share the immutable account lock.
    internal async Task<Write> PrepareWriteAsync(string actorId, string expectedRevision, CancellationToken ct)
    {
        await LockActorAsync(actorId, ct);
        return await ReadWriteAsync(actorId, expectedRevision, ct);
    }

    private async Task<Write> ReadWriteAsync(string actorId, string expectedRevision, CancellationToken ct)
    {
        var profile = await db.UserProfiles.AsNoTracking().SingleOrDefaultAsync(p => p.UserId == actorId, ct);
        if (!string.Equals(expectedRevision, ETag(profile), StringComparison.Ordinal)) throw Conflict();
        return new(profile ?? new UserProfile { UserId = actorId, Revision = "" }, profile?.Revision);
    }

    internal static UserProfile NewNamedProfile(string userId, string displayName, DateTimeOffset now)
        => new() { UserId = userId, DisplayName = displayName, Revision = NewRevision(), UpdatedAt = now };

    private static string NewRevision() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    internal async Task PersistWriteAsync(Write write, CancellationToken ct, Guid? consumedChallenge = null)
    {
        var profile = write.Profile;
        profile.Revision = NewRevision();
        profile.UpdatedAt = clock.GetUtcNow();
        if (!db.Database.IsRelational())
        {
            if (write.PreviousRevision is null) db.UserProfiles.Add(profile);
            else
            {
                var tracked = await db.UserProfiles.FindAsync([profile.UserId], ct) ?? throw Conflict();
                var entry = db.Entry(tracked);
                entry.CurrentValues.SetValues(profile);
                entry.Property(item => item.Revision).OriginalValue = write.PreviousRevision;
            }
            await db.SaveChangesAsync(ct);
            return;
        }

        await db.ProfileContactChallenges.Where(c => c.UserId == profile.UserId
                && (c.State == ProfileContactChallengeState.PendingDelivery || c.State == ProfileContactChallengeState.Delivered)
                && (consumedChallenge == null || c.Id != consumedChallenge))
            .ExecuteUpdateAsync(setters => setters.SetProperty(c => c.State, ProfileContactChallengeState.Superseded), ct);
        if (write.PreviousRevision is null) db.UserProfiles.Add(profile);
        else
        {
            var changed = await db.UserProfiles.Where(p => p.UserId == profile.UserId && p.Revision == write.PreviousRevision)
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(p => p.DisplayName, profile.DisplayName)
                    .SetProperty(p => p.Biography, profile.Biography)
                    .SetProperty(p => p.ContactEmail, profile.ContactEmail)
                    .SetProperty(p => p.ContactEmailState, profile.ContactEmailState)
                    .SetProperty(p => p.Revision, profile.Revision)
                    .SetProperty(p => p.UpdatedAt, profile.UpdatedAt), ct);
            if (changed != 1) throw Conflict();
        }
    }

    private static string ETag(UserProfile? profile) => profile is null ? "\"0\"" : "\"" + profile.Revision + "\"";
    private static SelfProfileDto Projection(UserProfile? profile, bool hasAvatar)
        => new(profile?.DisplayName, profile?.Biography, hasAvatar,
            new ProfileContactEmailDto(profile?.ContactEmail, profile?.ContactEmailState ?? ProfileContactEmailState.None), ETag(profile));
    private static ProfileOperationException Denied() => new("profile_permission_denied", 403);
    private static ProfileOperationException Conflict() => new("profile_revision_mismatch", 412);
}
