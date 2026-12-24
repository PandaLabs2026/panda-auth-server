using System.Security.Cryptography;
using System.Text.Json;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

public sealed class SalesAdministratorProof(
    MfaChallengeStore challenges, SessionRevocationService sessions, IConfiguration config, TimeProvider clock)
{
    public const string EnabledKey = "Profile:SalesAdministratorDecisionEnabled";
    private const string Purpose = "self.sales-administrator.decide";

    internal async Task<Guid?> IssueAsync(PandaUser user, string sid, SalesAdministratorDecision decision, CancellationToken ct)
    {
        if (Binding(user, sid, decision) is not { } binding || await sessions.LiveSessionsAsync(user.Id, sid, ct) is null)
            return null;
        return await challenges.CreateAsync(Purpose, user.Id, binding, MfaOperationGrantService.GrantLifetime, ct);
    }

    internal async Task<long?> RedeemAsync(PandaUser user, string sid, SalesAdministratorDecisionRedemption input, CancellationToken ct)
    {
        if (Binding(user, sid, input.Decision) is not { } binding || await sessions.LiveSessionsAsync(user.Id, sid, ct) is null)
            return null;
        var proof = await challenges.ConsumeAsync(input.ProofId, Purpose, user.Id, ct);
        if (proof is null || proof.ExpiresAt <= clock.GetUtcNow() ||
            !CryptographicOperations.FixedTimeEquals(proof.Value, binding)) return null;
        return proof.ExpiresAt.Subtract(MfaOperationGrantService.GrantLifetime).ToUnixTimeSeconds();
    }

    private byte[]? Binding(PandaUser user, string sid, SalesAdministratorDecision decision)
    {
        if (!config.GetValue<bool>(EnabledKey) || config["Auth:Issuer"] is not { Length: > 0 } issuer ||
            user.Audience != AccountAudience.Public || user.Status != UserStatus.Active ||
            !user.TwoFactorEnabled || !user.EmailConfirmed || user.EmailActivationPending ||
            user.LockoutEnabled && user.LockoutEnd > clock.GetUtcNow() ||
            !Guid.TryParseExact(sid, "N", out _) || !decision.IsValid()) return null;
        return SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            issuer, subject = user.Id, sid, decision, version = AccountSecurityVersion.From(user),
        }));
    }
}
