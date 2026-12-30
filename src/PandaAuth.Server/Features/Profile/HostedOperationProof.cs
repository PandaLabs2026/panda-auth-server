using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

public sealed class HostedOperationProof(
    MfaChallengeStore challenges, SessionRevocationService sessions, PandaAuthDbContext db,
    IConfiguration config, TimeProvider clock)
{
    public const string EnabledKey = "Profile:HostedOperationProofEnabled";
    internal const string Purpose = "self.hosted-operation-proof";

    internal async Task<Guid?> IssueAsync(PandaUser user, string sid, HostedOperationContext operation, CancellationToken ct)
    {
        if (Binding(user, sid, operation) is not { } binding || !await IsEligibleAsync(user.Id, sid, ct))
            return null;
        return await challenges.CreateAsync(Purpose, user.Id, binding, MfaOperationGrantService.GrantLifetime, ct);
    }

    internal async Task<long?> RedeemAsync(PandaUser user, string sid, HostedOperationRedemption input, CancellationToken ct)
    {
        if (Binding(user, sid, input.Operation) is not { } binding || !await IsEligibleAsync(user.Id, sid, ct))
            return null;
        var proof = await challenges.ConsumeAsync(input.ProofId, Purpose, user.Id, ct);
        if (proof is null || proof.ExpiresAt <= clock.GetUtcNow() ||
            !CryptographicOperations.FixedTimeEquals(proof.Value, binding)) return null;
        return proof.ExpiresAt.Subtract(MfaOperationGrantService.GrantLifetime).ToUnixTimeSeconds();
    }

    // The legacy TwoFactorEnabled flag denotes reconfiguration, not an active authenticator.
    private async Task<bool> IsEligibleAsync(string subject, string sid, CancellationToken ct) =>
        await sessions.LiveSessionsAsync(subject, sid, ct, PublicSso.Enabled(config)) is not null &&
        !await TenantTotpPolicyService.IsDisabledForAsync(db, subject, ct) &&
        await db.TotpFactors.AnyAsync(factor => factor.UserId == subject &&
            factor.ConfirmedAt != null && factor.RevokedAt == null, ct);

    private byte[]? Binding(PandaUser user, string sid, HostedOperationContext operation)
    {
        if (!config.GetValue<bool>(EnabledKey) || config["Auth:Issuer"] is not { Length: > 0 } issuer ||
            user.Audience != AccountAudience.Public || user.Status != UserStatus.Active ||
            !user.EmailConfirmed || user.EmailActivationPending ||
            user.LockoutEnabled && user.LockoutEnd > clock.GetUtcNow() ||
            !Guid.TryParseExact(sid, "N", out _) || !operation.IsValid()) return null;
        return SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            issuer, client = config["Profile:HostedSecurityClientId"], subject = user.Id, sid, operation,
            version = AccountSecurityVersion.From(user),
        }));
    }
}
