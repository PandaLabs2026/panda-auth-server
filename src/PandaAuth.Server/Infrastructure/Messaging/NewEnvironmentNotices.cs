using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Messaging;

internal sealed class NewEnvironmentNotices(PandaAuthDbContext db, IDataProtectionProvider protection, TimeProvider clock,
    NewEnvironmentRecipients approved)
{
    private const string Kind = "login.new_environment";

    private IDataProtector Recipient(Guid id, string subject, string language) =>
        protection.CreateProtector("PandaAuth.NewEnvironmentNotice.v1", id.ToString("N"), subject, language);

    private IQueryable<PandaUser> Eligible(string subject) => db.Users.AsNoTracking().Where(u =>
        u.Id == subject && u.Audience == AccountAudience.Public && u.Status == UserStatus.Active &&
        u.EmailConfirmed && !u.EmailActivationPending && u.Email != null && u.Email != "");

    // Only the authoritative Auth producer may stage a decision. It supplies a
    // stable ID and commits the event and delivery together via SaveChanges.
    // No network work or inference from browser/session data on the login path.
    internal async Task StageAsync(Guid eventId, string subject, CancellationToken ct)
    {
        if (eventId == Guid.Empty || string.IsNullOrWhiteSpace(subject)) throw new ArgumentException();
        if (db.Database.CurrentTransaction == null)
            throw new InvalidOperationException("Stage notices in the Auth event transaction.");
        // Serialize concurrent replays before looking up the original decision.
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT pg_advisory_xact_lock(20261229, hashtext({eventId.ToString("N")}))", ct);
        var local = db.NewEnvironmentNotices.Local.FirstOrDefault(x => x.EventId == eventId);
        var prior = local?.Event.UserId ?? await db.NewEnvironmentNotices.AsNoTracking().Where(x => x.EventId == eventId)
            .Select(x => x.Event.UserId).SingleOrDefaultAsync(ct);
        if (prior == subject) return;
        if (prior != null) throw new InvalidOperationException("Event subject mismatch.");

        var contact = await Eligible(subject).Select(u => new
        {
            u.Email,
            Language = db.PublicAccountPreferences.Where(p => p.UserId == u.Id).Select(p => p.Language).SingleOrDefault()
        }).SingleOrDefaultAsync(ct);
        var now = clock.GetUtcNow();
        var language = contact?.Language == "en" ? "en" : "zh-CN";
        var eligible = approved.Allows(contact?.Email);
        db.NewEnvironmentNotices.Add(new NewEnvironmentNotice
        {
            EventId = eventId,
            Event = new SecurityEvent { UserId = subject, EventType = Kind, CreatedAt = now },
            ProtectedRecipient = eligible ? Recipient(eventId, subject, language).Protect(contact!.Email!) : null,
            Language = eligible ? language : null,
            AvailableAt = eligible ? now : null,
            Accepted = eligible ? null : false
        });
    }

    // Claim before I/O. The lease expires even on process death, timeout or
    // ambiguous acceptance. Late workers cannot acknowledge a newer lease.
    internal async Task<bool> DeliverNextAsync(NotifyEmailSender sender, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var due = db.NewEnvironmentNotices.Where(n => n.AvailableAt <= now && n.Accepted == null);
        var id = await due.OrderBy(n => n.AvailableAt).ThenBy(n => n.EventId)
            .Select(n => (Guid?)n.EventId).FirstOrDefaultAsync(ct);
        if (id is null) return false;
        var lease = Guid.NewGuid();
        if (await due.Where(n => n.EventId == id).ExecuteUpdateAsync(s => s
            .SetProperty(n => n.Lease, lease).SetProperty(n => n.AvailableAt, now.AddMinutes(1)), ct) != 1)
            return false;

        var owned = db.NewEnvironmentNotices.Where(n => n.EventId == id && n.Lease == lease);
        var item = await owned.AsNoTracking().Include(n => n.Event).SingleOrDefaultAsync(ct);
        if (item == null) return false;
        if (item.Event.EventType != Kind || item.Event.UserId is not { } subject ||
            item.Language is not ("zh-CN" or "en") || item.ProtectedRecipient == null)
            throw new InvalidOperationException("Invalid security notice.");
        var email = Recipient(item.EventId, subject, item.Language).Unprotect(item.ProtectedRecipient);
        var user = await Eligible(subject).SingleOrDefaultAsync(ct);
        bool? accepted;
        try
        {
            accepted = user != null && approved.Allows(email) && await sender.SendNewEnvironmentLoginAsync(
                user, item.EventId, subject, email, item.Language, ct);
        }
        catch (NotifyEmailSender.TerminalNotifyReplayException)
        {
            // A retained receipt cannot be redelivered with the same key.
            // Quarantine for review, without asserting successful delivery.
            await FinishAsync(null);
            throw;
        }
        await FinishAsync(accepted);
        return true;

        Task<int> FinishAsync(bool? outcome) =>
            owned.ExecuteUpdateAsync(s => s.SetProperty(n => n.Accepted, outcome)
            .SetProperty(n => n.AvailableAt, (DateTimeOffset?)null).SetProperty(n => n.Lease, (Guid?)null)
            .SetProperty(n => n.ProtectedRecipient, (string?)null).SetProperty(n => n.Language, (string?)null), ct);
    }
}
