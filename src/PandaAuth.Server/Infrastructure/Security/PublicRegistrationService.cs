using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Server.Infrastructure.Security;

internal sealed class PublicRegistrationService(
    PandaAuthDbContext db, UserService users, IEmailSender email, IPwnedPasswordChecker passwords, TimeProvider clock)
{
    internal async Task<Guid> BeginAsync(Guid transactionId, string address, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        address = address.Trim();
        if (transactionId == Guid.Empty || address.Length > 254 || !new EmailAddressAttribute().IsValid(address))
            return id;

        var normalized = users.NormalizeEmail(address)!;
        var now = clock.GetUtcNow();
        var threshold = now.AddMinutes(-20);
        var proof = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));

        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT pg_advisory_xact_lock(hashtextextended({normalized}, 20261209))", ct);
            if (await db.Users.AnyAsync(user => user.NormalizedEmail == normalized ||
                    user.NormalizedUserName == normalized, ct) ||
                await db.PublicRegistrationChallenges.CountAsync(x =>
                    x.NormalizedEmail == normalized && x.IssuedAt >= threshold, ct) >= 3)
                return id;

            db.PublicRegistrationChallenges.Add(new PublicRegistrationChallenge
            {
                Id = id, TransactionId = transactionId, Email = address, NormalizedEmail = normalized,
                ProofHash = Hash(proof), IssuedAt = now, ExpiresAt = now.AddMinutes(20),
            });
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }

        await email.SendAsync(address, "Verify your Panda Labs email",
            $"<p>Your Panda Labs registration code is <strong>{proof}</strong>.</p>", ct);
        return id;
    }

    internal async Task<PandaUser?> CompleteAsync(Guid transactionId, Guid challengeId, string proof,
        string password, CancellationToken ct)
    {
        if (transactionId == Guid.Empty || proof.Length != 32 || password.Length is < 1 or > 128)
            return null;

        var challenge = await db.PublicRegistrationChallenges.AsNoTracking().SingleOrDefaultAsync(
            x => x.Id == challengeId && x.TransactionId == transactionId, ct);
        if (challenge is null || challenge.ConsumedAt is not null || challenge.ExpiresAt <= clock.GetUtcNow() ||
            !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(challenge.ProofHash), Convert.FromHexString(Hash(proof))))
            return null;
        if ((await passwords.CheckAsync(password, ct)).Rejected)
            return null;

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var now = clock.GetUtcNow();
        var claimed = await db.PublicRegistrationChallenges.Where(x => x.Id == challengeId &&
                x.TransactionId == transactionId && x.ConsumedAt == null && x.ExpiresAt > now)
            .ExecuteUpdateAsync(update => update.SetProperty(x => x.ConsumedAt, now), ct);
        if (claimed != 1)
            return null;

        var account = new PandaUser
        {
            UserName = challenge.Email, Email = challenge.Email,
            EmailConfirmed = true, Audience = AccountAudience.Public,
        };
        if (!(await users.CreateAsync(account, password)).Succeeded)
            return null;

        await transaction.CommitAsync(ct);
        return account;
    }

    internal async Task<bool> TryIssueResultAsync(Guid challenge, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return await db.PublicRegistrationChallenges.Where(x => x.Id == challenge &&
                x.ConsumedAt != null && x.ConsumedAt >= now.AddMinutes(-5) && x.ResultIssuedAt == null)
            .ExecuteUpdateAsync(update => update.SetProperty(x => x.ResultIssuedAt, now), ct) == 1;
    }

    private static string Hash(string proof) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(proof)));
}
