using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Authorization;

// This binding is supplied by the server after validating the issuer, tenant and client
// registration. The caller supplies the exact scope/resource context of the initial request.
internal sealed record NativeLoginBinding(
    TenantId TenantId, Uri Issuer, string ClientId, string CodeChallenge, string? Scope,
    ImmutableArray<string> Resources, string? RedirectUri, string? Nonce = null, string? ResourceRevision = null,
    bool UseEmail = false)
{
    internal string StorageKey
    {
        get
        {
            var key = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
            {
                Tenant = TenantId.Value,
                Issuer = Issuer.AbsoluteUri,
                ClientId,
                CodeChallenge,
                Scope,
                Resources,
                RedirectUri,
                Nonce,
            })));
            if (ResourceRevision is not null)
                key = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes($"{key}:{ResourceRevision}")));
            // Old handles are bound to the username lane and cannot complete after a client switches.
            return UseEmail ? Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes($"{key}:email"))) : key;
        }
    }
}

internal enum NativeLoginStatus
{
    TotpRequired,
    BrowserLoginRequired,
    InvalidCredentials,
    InvalidChallenge,
    RateLimited,
    Cancelled,
    Verified,
}

internal sealed record NativeLoginResult(NativeLoginStatus Status, Guid? Challenge = null, PandaUser? User = null,
    long? PasswordOnlyPolicyRevision = null);

internal sealed class NativeLoginChallengeService(
    MfaChallengeStore challenges,
    UserService users,
    LoginSessionService sessions,
    LoginRateLimiter limiter,
    IPasswordHasher hasher,
    DummyPasswordHash dummyPassword,
    MfaService mfa,
    LoginAuditWriter loginAudit,
    TimeProvider clock,
    NativeLoginRoute.Settings settings,
    IConfiguration configuration,
    TenantTotpPolicyService? tenantTotp = null)
{
    private const string Purpose = "native-login-totp";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    internal async Task<NativeLoginResult> StartAsync(
        NativeLoginBinding binding, string identifier, string password, string? ipAddress, string? userAgent, CancellationToken ct,
        bool acceptPasswordOnly = false)
    {
        identifier = identifier.Trim();
        using var ipLease = limiter.AttemptByIp(ipAddress);
        if (!ipLease.IsAcquired) return new(NativeLoginStatus.RateLimited);
        using var accountLease = limiter.AttemptByAccount(identifier);
        if (!accountLease.IsAcquired) return new(NativeLoginStatus.RateLimited);

        var account = binding.UseEmail
            ? await users.FindByVerifiedEmailAsync(identifier, ct)
            : await users.FindByNameAsync(identifier);
        var (verified, failure, policyRevision) = await VerifyPasswordAsync(binding, account, password, acceptPasswordOnly, ct);
        await loginAudit.RecordAsync(new LoginLog
        {
            UserId = account?.Id,
            UserName = identifier,
            ClientId = binding.ClientId,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            Succeeded = verified is not null,
            FailureReason = failure,
        }, ct);
        if (verified is null) return new(NativeLoginStatus.InvalidCredentials);
        if (failure == "browser_login_required") return new(NativeLoginStatus.BrowserLoginRequired);
        if (policyRevision is not null)
            return new(NativeLoginStatus.Verified, User: verified, PasswordOnlyPolicyRevision: policyRevision);

        var pending = new PendingUser(verified.Id, AccountSecurityVersion.From(verified), verified.PlatformAccessVersion);
        var value = JsonSerializer.SerializeToUtf8Bytes(pending);
        var challenge = await challenges.CreateAsync(Purpose, binding.StorageKey, value, Lifetime, ct);
        return new(NativeLoginStatus.TotpRequired, challenge);
    }

    internal async Task<NativeLoginResult> VerifyTotpAsync(
        NativeLoginBinding binding, Guid handle, string otp, string? ipAddress, CancellationToken ct)
    {
        using var ipLease = limiter.AttemptMfaChallengeByIp(ipAddress);
        if (!ipLease.IsAcquired) return new(NativeLoginStatus.RateLimited);
        var stored = await challenges.ConsumeAsync(handle, Purpose, binding.StorageKey, ct);
        if (stored is null) return new(NativeLoginStatus.InvalidChallenge);

        var pending = JsonSerializer.Deserialize<PendingUser>(stored.Value);
        if (pending is null) return new(NativeLoginStatus.InvalidChallenge);
        using var accountLease = limiter.AttemptMfaChallengeByUser(pending.UserId);
        if (!accountLease.IsAcquired) return new(NativeLoginStatus.RateLimited);
        var current = await users.FindByIdAsync(pending.UserId);
        if (!Matches(binding, current, pending)) return new(NativeLoginStatus.InvalidChallenge);

        if (!await mfa.VerifyAsync(pending.UserId, otp, ct))
        {
            var replacement = await challenges.TryCreateUntilAsync(Purpose, binding.StorageKey, stored.Value, stored.ExpiresAt, ct);
            return replacement is null ? new(NativeLoginStatus.InvalidChallenge) : new(NativeLoginStatus.InvalidCredentials, replacement);
        }

        var reloaded = await users.ReloadAsync(pending.UserId);
        if (stored.ExpiresAt <= clock.GetUtcNow() || !Matches(binding, reloaded, pending))
            return new(NativeLoginStatus.InvalidChallenge);
        return new(NativeLoginStatus.Verified, User: reloaded);
    }

    internal async Task<NativeLoginResult> CancelAsync(
        NativeLoginBinding binding, Guid handle, string? ipAddress, CancellationToken ct)
    {
        using var lease = limiter.AttemptMfaChallengeByIp(ipAddress);
        if (!lease.IsAcquired) return new(NativeLoginStatus.RateLimited);
        var cancelled = await challenges.ConsumeAsync(handle, Purpose, binding.StorageKey, ct);
        return new(cancelled is null ? NativeLoginStatus.InvalidChallenge : NativeLoginStatus.Cancelled);
    }

    private async Task<(PandaUser? User, string? Failure, long? PasswordOnlyPolicyRevision)> VerifyPasswordAsync(
        NativeLoginBinding binding, PandaUser? account, string password, bool acceptPasswordOnly, CancellationToken ct)
    {
        if (account is not { Status: UserStatus.Active })
        {
            await hasher.VerifyAsync(dummyPassword.Value, password, ct);
            return (null, account is null ? "user_not_found" : "account_frozen", null);
        }

        if (!AllowsSubject(binding, account.Id))
        {
            await hasher.VerifyAsync(dummyPassword.Value, password, ct);
            return (null, "pilot_subject_not_allowed", null);
        }

        var passwordResult = await sessions.CheckPasswordSignInAsync(account, password, lockoutOnFailure: true);
        if (!passwordResult.Succeeded && !passwordResult.RequiresMfaReconfiguration)
            return (null, passwordResult.IsLockedOut ? "locked_out" : passwordResult.IsNotAllowed ? "not_allowed" : "wrong_password", null);
        if (passwordResult.User is not { SecurityStamp.Length: > 0 } verified)
            return (null, "not_allowed", null);

        var (mode, revision) = tenantTotp is null ? (TenantTotpMode.Legacy, 0L) : await tenantTotp.StateForAsync(verified.Id, ct);
        if (mode == TenantTotpMode.Disabled)
            return acceptPasswordOnly && passwordResult.Succeeded && verified.EmailConfirmed
                ? (verified, null, revision)
                : (verified, "browser_login_required", null);

        var hasTotp = await mfa.HasVerifiableFactorAsync(verified.Id, ct);
        if (mode == TenantTotpMode.Required && (!verified.EmailConfirmed || !hasTotp))
            return (verified, "browser_login_required", null);
        if (!verified.EmailConfirmed || !hasTotp)
            return (null, "not_allowed", null);
        return (verified, null, null);
    }

    private bool Matches(NativeLoginBinding binding, PandaUser? user, PendingUser pending)
        => user is { Status: UserStatus.Active, EmailConfirmed: true, SecurityStamp.Length: > 0 }
            && AllowsSubject(binding, user.Id)
            && string.Equals(AccountSecurityVersion.From(user), pending.SecurityVersion, StringComparison.Ordinal)
            && user.PlatformAccessVersion == pending.PlatformAccessVersion;

    private bool AllowsSubject(NativeLoginBinding binding, string subject)
        => binding.ResourceRevision is null ? settings.AllowsSubject(subject, configuration)
            : settings.DedicatedResource is { } resource && resource.IsCurrent(configuration)
                && (!resource.RequirePilotSubjectAdmission || settings.AllowsSubject(subject, configuration));

    private sealed record PendingUser(string UserId, string SecurityVersion, long PlatformAccessVersion = 0);
}
