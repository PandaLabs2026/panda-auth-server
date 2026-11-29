using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Server.Infrastructure.Security.Mfa;

public sealed record TotpEnrollment(Guid FactorId, string Secret, string ProvisioningUri);

/// <summary>Creates and confirms the encrypted TOTP factor（AUTH-DELIVERY-002 起 TOTP 为唯一可验证因子，可作首因子绑定）。</summary>
public sealed class TotpFactorService(PandaAuthDbContext db, TotpSecretProtector protector, TimeProvider clock)
{
    public async Task<TotpEnrollment> BeginEnrollmentAsync(
        string userId, CancellationToken cancellationToken)
    {
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
        if (await TenantTotpPolicyService.IsDisabledForAsync(db, userId, cancellationToken))
            throw new MfaPolicyException("Tenant policy has disabled two-step verification.");
        var pending = await db.TotpFactors
            .Where(item => item.UserId == userId && item.RevokedAt == null && item.ConfirmedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var pendingFactor in pending)
            pendingFactor.RevokedAt = clock.GetUtcNow();
        // Release the pending slot before inserting, but roll both writes back on failure.
        if (pending.Count > 0) await db.SaveChangesAsync(cancellationToken);
        // 轮换注册（AUTH-DELIVERY-002）：允许已有确认因子时再开一个 pending——旧因子在
        // 新因子确认成功时由 ConfirmAsync 在同一事务内撤销。先撤后建会在
        // 「撤了旧的、新的未确认」间留下无因子窗口（确认失败即锁死），故必须并存过渡。

        var factor = new MfaTotpFactor { Id = Guid.NewGuid(), UserId = userId, CreatedAt = clock.GetUtcNow() };
        var secret = RandomNumberGenerator.GetBytes(20);
        var protectedSecret = protector.Protect(userId, factor.Id, secret);
        factor.KeyVersion = protectedSecret.KeyVersion;
        factor.Nonce = protectedSecret.Nonce;
        factor.Ciphertext = protectedSecret.Ciphertext;
        factor.Tag = protectedSecret.Tag;
        db.TotpFactors.Add(factor);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        var encoded = Base32(secret);
        return new TotpEnrollment(factor.Id, encoded,
            $"otpauth://totp/{Uri.EscapeDataString("PandaAuth")}:" + Uri.EscapeDataString(userId) +
            $"?secret={encoded}&issuer=PandaAuth&algorithm=SHA1&digits=6&period=30");
    }

    /// <summary>待确认因子有效期；超时未确认的 secret 不得在未来被悄悄激活。</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);

    public async Task<bool> ConfirmAsync(string userId, Guid factorId, string code, CancellationToken cancellationToken)
    {
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
        if (await TenantTotpPolicyService.IsDisabledForAsync(db, userId, cancellationToken))
            return false;
        // 只允许确认“待确认”因子：已确认因子只能走 VerifyAsync/assert，不能借确认端点重新获得 MFA 事实。
        var factor = await db.TotpFactors.SingleOrDefaultAsync(
            item => item.Id == factorId && item.UserId == userId && item.RevokedAt == null && item.ConfirmedAt == null,
            cancellationToken);
        if (factor is null) return false;
        if (clock.GetUtcNow() - factor.CreatedAt > PendingLifetime) return false;
        var secret = protector.Unprotect(userId, factor.Id, new ProtectedTotpSecret(factor.KeyVersion, factor.Nonce, factor.Ciphertext, factor.Tag));
        if (!TotpVerifier.TryVerify(secret, code, clock.GetUtcNow(), factor.LastAcceptedTimeStep, out var step)) return false;
        // The confirmed slot is unique. Revoke before promoting, within one transaction:
        // other connections keep seeing the old factor until the entire replacement commits.
        var superseded = await db.TotpFactors
            .Where(item => item.UserId == userId && item.RevokedAt == null && item.ConfirmedAt != null)
            .ToListAsync(cancellationToken);
        foreach (var stale in superseded) stale.RevokedAt = clock.GetUtcNow();
        if (superseded.Count > 0) await db.SaveChangesAsync(cancellationToken);
        factor.LastAcceptedTimeStep = step;
        factor.ConfirmedAt = clock.GetUtcNow();
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    public async Task<bool> VerifyAsync(string userId, string code, CancellationToken cancellationToken)
    {
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
        if (await TenantTotpPolicyService.IsDisabledForAsync(db, userId, cancellationToken))
            return false;
        var factor = await db.TotpFactors.SingleOrDefaultAsync(item => item.UserId == userId && item.RevokedAt == null && item.ConfirmedAt != null, cancellationToken);
        if (factor is null) return false;
        var secret = protector.Unprotect(userId, factor.Id, new ProtectedTotpSecret(factor.KeyVersion, factor.Nonce, factor.Ciphertext, factor.Tag));
        if (!TotpVerifier.TryVerify(secret, code, clock.GetUtcNow(), factor.LastAcceptedTimeStep, out var step)) return false;
        factor.LastAcceptedTimeStep = step;
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private static string Base32(byte[] bytes)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var output = new System.Text.StringBuilder((bytes.Length * 8 + 4) / 5);
        var buffer = 0;
        var bits = 0;
        foreach (var value in bytes)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5) { output.Append(alphabet[(buffer >> (bits -= 5)) & 31]); }
        }
        if (bits > 0) output.Append(alphabet[(buffer << (5 - bits)) & 31]);
        return output.ToString();
    }
}
