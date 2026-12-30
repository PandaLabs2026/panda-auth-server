using PandaAuth.Server.Infrastructure.Messaging;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Account;

public sealed partial class MfaController
{
    private const string DevicePurpose = "self.devices.revoke-others";

    public sealed class DeviceConfirmation
    {
        public Guid? ChallengeId { get; init; }
        public string[]? ExpectedOthers { get; init; }
        public string? CurrentPassword { get; init; }
        public string? TotpCode { get; init; }
    }

    // Credentials stay on the ticket-bound hosted route. Only a digest is stored.
    [HttpPost("~" + PandaAuthProfileApi.HostedSecurityMfa + "/devices/revoke-others")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ConfirmOtherDevices([FromBody] DeviceConfirmation? input,
        [FromServices] MfaChallengeStore challenges, [FromServices] SessionRevocationService directory,
        [FromServices] IConfiguration config, [FromServices] TimeProvider clock, CancellationToken ct)
    {
        var browser = HostedSecurityHandoff.Current(HttpContext);
        if (!(config.GetValue<bool>(LoginSessionService.AccountSsoKey) ||
              (PublicSso.Enabled(config) && browser?.Scheme == PublicSso.Scheme)) || !AccountAdmission.IsUnified(config) ||
            !config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) || mfa is null) return Forbid();
        var user = await CurrentAsync();
        if (user is null || browser is null || user.Id != browser.Subject) return Forbid();
        if (input?.ExpectedOthers is not { Length: > 0 } expected) return BadRequest();
        if (RateGate(user.Id) is { } limited) return limited;

        // Consume before checking scope or credentials. A failed attempt needs fresh confirmation.
        var challenge = input.ChallengeId is Guid id
            ? await challenges.ConsumeAsync(id, DevicePurpose, user.Id, ct) : null;
        if (input.ChallengeId.HasValue && challenge is null) return Conflict();

        var scoped = browser.Scheme == PublicSso.Scheme;
        var live = await directory.LiveSessionsAsync(user.Id, browser.Sid, ct, scoped);
        if (live is null || live.Count != expected.Length + 1) return Conflict();
        var others = live.Select(s => SessionRevocationService.Describe(s, browser.Sid))
            .Where(s => !s.Current).Select(s => s.Selector).Order(StringComparer.Ordinal).ToArray();
        if (!others.SequenceEqual(expected.Order(StringComparer.Ordinal))) return Conflict();

        var status = await mfa.GetStatusAsync(user.Id, ct);
        if (status.RequiresReconfiguration || (user.TwoFactorEnabled && !status.HasActiveFactor)) return Forbid();
        var binding = SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            browser.Subject, browser.Sid, browser.Location, others, status.HasActiveFactor,
            version = AccountSecurityVersion.From(user),
        }));
        if (challenge is null)
        {
            if (input.CurrentPassword is not null || input.TotpCode is not null) return BadRequest();
            var challengeId = await challenges.CreateAsync(DevicePurpose, user.Id, binding,
                MfaOperationGrantService.GrantLifetime, ct);
            return Ok(new { challengeId, totpRequired = status.HasActiveFactor });
        }

        if (!CryptographicOperations.FixedTimeEquals(binding, challenge.Value)) return Conflict();
        if (string.IsNullOrEmpty(input.CurrentPassword)) return BadRequest();
        if (user.EmailActivationPending || (user.LockoutEnabled && user.LockoutEnd > clock.GetUtcNow())) return Forbid();
        if (status.HasActiveFactor)
        {
            // Same order as MFA operation grants. Password-only sign-in rejects enrolled accounts.
            if (string.IsNullOrWhiteSpace(input.TotpCode) ||
                !await totpFactors.VerifyAsync(user.Id, input.TotpCode.Trim(), ct) ||
                !await users.CheckPasswordAsync(user, input.CurrentPassword)) return Forbid();
        }
        else if (!(await sessions.CheckPasswordSignInAsync(user, input.CurrentPassword, lockoutOnFailure: true)).Succeeded)
            return Forbid();
        if (clock.GetUtcNow() >= challenge.ExpiresAt ||
            !await directory.RevokeConfirmedOthersAsync(user.Id, browser.Sid, others, ct, scoped)) return Conflict();
        if (notices is not null) await notices.SendAsync(user, AccountNotice.OtherDevicesSignedOut);
        return NoContent();
    }
}
