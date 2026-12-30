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
    public sealed record HostedOperationConfirmation(
        [property: JsonRequired] HostedOperationContext Operation,
        [property: JsonRequired] string CurrentPassword,
        [property: JsonRequired] string TotpCode);

    [HttpPost("~" + HostedOperationProofApi.Issue)]
    [ValidateAntiForgeryToken]
    [RequestSizeLimit(2048)]
    public async Task<IActionResult> AuthorizeHostedOperation([FromBody] HostedOperationConfirmation? input,
        [FromServices] HostedOperationProof proofs, [FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>(HostedOperationProof.EnabledKey)) return NotFound();
        var browser = HostedSecurityHandoff.Current(HttpContext);
        if (browser is null || !LoginSessionService.IsPublic(browser.Scheme) || await CurrentAsync() is not
            { Audience: AccountAudience.Public, Status: PandaAuth.Shared.UserStatus.Active, EmailConfirmed: true } user ||
            user.Id != browser.Subject || user.EmailActivationPending) return RejectHostedProof("session");
        if (input?.Operation is not { } operation || !operation.IsValid() ||
            string.IsNullOrEmpty(input.CurrentPassword) || input.TotpCode is not { Length: 6 } ||
            !input.TotpCode.All(char.IsAsciiDigit) ||
            !Uri.TryCreate(browser.Location, UriKind.Absolute, out var target) || target.Fragment != "#state=" + operation.State)
            return BadRequest();
        if (RateGate(user.Id) is { } limited) return limited;
        if (!await users.CheckPasswordAsync(user, input.CurrentPassword)) return RejectHostedProof("password");
        if (!await totpFactors.VerifyAsync(user.Id, input.TotpCode, ct)) return RejectHostedProof("totp");
        var proof = await proofs.IssueAsync(user, browser.Sid, operation, ct);
        return proof is { } id ? Ok(new HostedOperationGrant(id)) : RejectHostedProof("grant");
    }

    private IActionResult RejectHostedProof(string stage)
    {
        logger.LogDebug("Hosted operation proof refused at {Stage}", stage);
        return StatusCode(StatusCodes.Status403Forbidden);
    }
}
