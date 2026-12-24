using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using System.Text.Json.Serialization;

namespace PandaAuth.Server.Features.Account;

public sealed partial class MfaController
{
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record SalesAdministratorConfirmation(
        [property: JsonRequired] SalesAdministratorDecision Decision,
        [property: JsonRequired] string CurrentPassword,
        [property: JsonRequired] string TotpCode);

    [HttpPost("~" + SalesAdministratorDecisionApi.HostedProof)]
    [ValidateAntiForgeryToken]
    [RequestSizeLimit(2048)]
    public async Task<IActionResult> AuthorizeSalesAdministratorDecision([FromBody] SalesAdministratorConfirmation? input,
        [FromServices] SalesAdministratorProof proofs, [FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>(SalesAdministratorProof.EnabledKey)) return NotFound();
        var browser = HostedSecurityHandoff.Current(HttpContext);
        if (browser?.Scheme != LoginSessionService.PublicScheme || await CurrentAsync() is not
            { Audience: AccountAudience.Public, Status: PandaAuth.Shared.UserStatus.Active, TwoFactorEnabled: true, EmailConfirmed: true } user ||
            user.Id != browser.Subject || user.EmailActivationPending) return Forbid();
        if (input?.Decision is not { } decision || !decision.IsValid() ||
            string.IsNullOrEmpty(input.CurrentPassword) || input.TotpCode is not { Length: 6 } ||
            !input.TotpCode.All(char.IsAsciiDigit) ||
            !Uri.TryCreate(browser.Location, UriKind.Absolute, out var target) || target.Fragment != "#state=" + decision.State)
            return BadRequest();
        if (RateGate(user.Id) is { } limited) return limited;
        if (!await users.CheckPasswordAsync(user, input.CurrentPassword) ||
            !await totpFactors.VerifyAsync(user.Id, input.TotpCode, ct)) return Forbid();
        var proof = await proofs.IssueAsync(user, browser.Sid, decision, ct);
        return proof is { } id ? Ok(new SalesAdministratorDecisionProof(id)) : Forbid();
    }
}
