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
    PandaAuthDbContext db, UserService users, IEmailSender email, IPwnedPasswordChecker passwords, TimeProvider clock,
    IConfiguration configuration, ILogger<PublicRegistrationService> logger)
{
    internal async Task<Guid> BeginAsync(Guid transactionId, string address, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        address = address.Trim();
        if (transactionId == Guid.Empty || address.Length > 254 || !new EmailAddressAttribute().IsValid(address))
            return id;

        var issuanceBudget = configuration.GetValue("Auth:PublicRegistration:IssuanceBudget", 120);
        if (issuanceBudget is < 1 or > 1000)
            return id;

        var useEmail = AccountEmailLogin.UsesEmail(configuration, AccountAudience.Public);
        var normalized = users.NormalizeEmail(address)!;
        var now = clock.GetUtcNow();
        var threshold = now.AddMinutes(-20);
        var proof = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));

        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            // Reserve the shared mail budget across instances before issuing a challenge.
            await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(20261209, 1)", ct);
            if (await db.PublicRegistrationChallenges.CountAsync(x => x.IssuedAt >= threshold, ct) >= issuanceBudget)
                return id;
            if (await db.Users.AnyAsync(user => user.NormalizedEmail == normalized ||
                    (!useEmail && user.NormalizedUserName == normalized), ct) ||
                await db.PublicRegistrationChallenges.CountAsync(x =>
                    x.NormalizedEmail == normalized && x.IssuedAt >= threshold, ct) >= 3)
                return id;

            await db.Database.ExecuteSqlInterpolatedAsync($"""
                DELETE FROM panda_public_registration_challenges WHERE "Id" IN (
                    SELECT "Id" FROM panda_public_registration_challenges
                    WHERE "ExpiresAt" < {now.AddDays(-1)} ORDER BY "ExpiresAt" LIMIT 100
                )
                """, ct);

            db.PublicRegistrationChallenges.Add(new PublicRegistrationChallenge
            {
                Id = id, TransactionId = transactionId, Email = address, NormalizedEmail = normalized,
                ProofHash = Hash(proof, useEmail), IssuedAt = now, ExpiresAt = now.AddMinutes(20),
            });
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }

        try
        {
            await email.SendAsync(address, "验证你的邮箱",
                $"<p>你的注册验证码为 <strong>{proof}</strong>，20 分钟内有效。</p>", ct);
        }
        catch (Exception error) when (error is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning("Public registration email delivery failed ({ErrorType})", error.GetType().Name);
        }
        return id;
    }

    internal async Task<PandaUser?> CompleteAsync(Guid transactionId, Guid challengeId, string proof,
        string password, CancellationToken ct)
    {
        if (transactionId == Guid.Empty || proof.Length != 32 || password.Length is < 1 or > 128)
            return null;

        var useEmail = AccountEmailLogin.UsesEmail(configuration, AccountAudience.Public);
        var challenge = await db.PublicRegistrationChallenges.AsNoTracking().SingleOrDefaultAsync(
            x => x.Id == challengeId && x.TransactionId == transactionId, ct);
        if (challenge is null || challenge.ConsumedAt is not null || challenge.ExpiresAt <= clock.GetUtcNow() ||
            !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(challenge.ProofHash), Convert.FromHexString(Hash(proof, useEmail))))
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
            Email = challenge.Email,
            EmailConfirmed = true, Audience = AccountAudience.Public,
        };
        account.UserName = useEmail ? AccountEmailLogin.CompatibilityUserName(account) : challenge.Email;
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

    private static string Hash(string proof, bool useEmail) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(useEmail ? "email:" + proof : proof)));
}
