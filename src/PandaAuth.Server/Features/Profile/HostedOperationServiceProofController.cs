using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Profile;

[ApiController]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class HostedOperationServiceProofController : ControllerBase
{
    [HttpPost(HostedOperationProofApi.RedeemForService)]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> Redeem([FromBody] HostedOperationServiceRedemption? input,
        [FromServices] HostedOperationProof proofs, [FromServices] UserService users,
        [FromServices] IConfiguration config, CancellationToken ct)
    {
        var clientId = config["Profile:HostedOperationServiceClientId"];
        if (!config.GetValue<bool>("Profile:HostedOperationServiceProofEnabled") ||
            !config.GetValue<bool>(HostedOperationProof.EnabledKey) || string.IsNullOrWhiteSpace(clientId) ||
            clientId == config["Profile:HostedSecurityClientId"])
            return NotFound();
        if (!Request.IsHttps || Request.Headers.ContainsKey("Cookie") || Request.Headers.Authorization.Count != 1)
            return Unauthenticated();

        var authentication = await HttpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authentication.Succeeded || authentication.Principal is not { } caller) return Unauthenticated();
        if (caller.GetClaims(Claims.Issuer) is not [var issuer] ||
            config["Auth:Issuer"] is not { Length: > 0 } configuredIssuer ||
            issuer != (configuredIssuer.EndsWith('/') ? configuredIssuer : configuredIssuer + "/") ||
            caller.GetClaims(PandaAuthClaims.SubjectType) is not [PandaAuthClaims.SubjectTypes.Machine] ||
            caller.GetClaims(Claims.Subject) is not [var subject] || subject != clientId ||
            caller.GetClaims(Claims.ClientId) is not [var client] || client != clientId ||
            caller.GetAudiences() is not [HostedOperationProofApi.ServiceAudience] ||
            caller.GetScopes() is not [HostedOperationProofApi.ServiceScope])
            return StatusCode(StatusCodes.Status403Forbidden);

        if (input is null || input.ProofId == Guid.Empty ||
            input.Subject is not { Length: > 0 and <= 450 } ||
            !Guid.TryParseExact(input.SessionId, "N", out _) ||
            input.Operation is not { } operation || !operation.IsValid())
            return BadRequest();
        if (await users.FindByIdAsync(input.Subject) is not { } actor)
            return StatusCode(StatusCodes.Status403Forbidden);
        var verified = await proofs.RedeemAsync(actor, input.SessionId,
            new HostedOperationRedemption(operation, input.ProofId), ct);
        return verified is { } at
            ? Ok(new HostedOperationServiceVerification(actor.Id, input.SessionId, operation, at))
            : StatusCode(StatusCodes.Status403Forbidden);
    }

    private IActionResult Unauthenticated()
    {
        Response.Headers.WWWAuthenticate = "Bearer";
        return Unauthorized();
    }
}
