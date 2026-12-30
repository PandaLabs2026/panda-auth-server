using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.SessionState;

[ApiController]
[Route(PandaAuthSessionApi.Prefix)]
[Authorize(
    AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = SessionStateAuthorization.PolicyName)]
public sealed class SessionStateController(SessionRevocationService revocations, IConfiguration? configuration = null) : ControllerBase
{
    [HttpPost("check")]
    public async Task<ActionResult<SessionStateCheckResponse>> Check(
        [FromBody] SessionStateCheckRequest? request,
        CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!TryGetSessionId(request?.SessionId, out var sessionId)) return BadRequest();
        if (!TryGetClientId(out var clientId)) return Forbid();

        var revoked = await revocations.IsRevokedAsync(clientId, sessionId, cancellationToken);
        return Ok(new SessionStateCheckResponse(revoked));
    }

    [HttpPost("revoke")]
    public async Task<IActionResult> Revoke(
        [FromBody] SessionStateRevokeRequest? request,
        CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!TryGetSessionId(request?.SessionId, out var sessionId)) return BadRequest();
        if (!TryGetClientId(out var clientId)) return Forbid();

        await revocations.RevokeAsync(clientId, sessionId, cancellationToken);
        return NoContent();
    }

    private bool TryGetClientId(out string clientId)
    {
        clientId = User.FindFirst(OpenIddict.Abstractions.OpenIddictConstants.Claims.ClientId)?.Value ?? string.Empty;
        return clientId is PandaAuthSessionApi.AdminClientId or PandaAuthSessionApi.MeClientId or
            PandaAuthSessionApi.PublicMeClientId or PublicWebClientRegistrationCommand.AccountSessionClient;
    }

    [HttpPost("sso/check")]
    public async Task<ActionResult<SessionStateCheckResponse>> CheckSso(
        [FromBody] SessionStateCheckRequest? request, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!TryGetClientId(out var clientId)) return Forbid();
        if (!TryGetSsoId(request?.SessionId, out var sid)) return BadRequest();
        if (clientId == PublicWebClientRegistrationCommand.AccountSessionClient && PublicSso.Enabled(configuration) &&
            !await revocations.IsPublicSessionAsync(sid, cancellationToken))
            return Ok(new SessionStateCheckResponse(true));
        return Ok(new SessionStateCheckResponse(await revocations.IsRevokedAsync(
            PandaAuthSessionApi.SsoPartition, sid, cancellationToken)));
    }

    [HttpPost("sso/revoke")]
    public async Task<IActionResult> RevokeSso(
        [FromBody] SessionStateRevokeRequest? request, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!TryGetClientId(out var clientId)) return Forbid();
        var scoped = PublicSso.Enabled(configuration);
        var standalone = clientId == PublicWebClientRegistrationCommand.AccountSessionClient &&
            (scoped || (configuration?.GetValue<bool>(LoginSessionService.AccountSsoKey) == true &&
            AccountAdmission.IsUnified(configuration)));
        if (!standalone && clientId is not (PandaAuthSessionApi.AdminClientId or PandaAuthSessionApi.MeClientId))
            return Forbid();
        if (!TryGetSsoId(request?.SessionId, out var sid)) return BadRequest();
        if (configuration?.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) != true)
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (scoped && standalone != await revocations.IsPublicSessionAsync(sid, cancellationToken))
            return Forbid();
        await revocations.RevokeAsync(PandaAuthSessionApi.SsoPartition, sid, cancellationToken);
        return NoContent();
    }

    private bool CanManageSessions() =>
        User.FindAll(OpenIddict.Abstractions.OpenIddictConstants.Claims.ClientId).Select(c => c.Value).ToArray()
            is [PublicWebClientRegistrationCommand.AccountSessionClient] &&
        (PublicSso.Enabled(configuration) || (configuration?.GetValue<bool>(LoginSessionService.AccountSsoKey) == true &&
         AccountAdmission.IsUnified(configuration) && configuration.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled)));

    [HttpPost("~" + PandaAuthSessionApi.SsoList)]
    public async Task<IActionResult> ListSessions([FromBody] BrowserSessionListRequest? request, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!CanManageSessions()) return Forbid();
        if (request is null || string.IsNullOrWhiteSpace(request.Subject) ||
            !TryGetSsoId(request.SessionId, out var sid)) return BadRequest();
        var live = await revocations.LiveSessionsAsync(request.Subject, sid, cancellationToken, PublicSso.Enabled(configuration));
        if (live is null) return Forbid();
        return Ok(live.Select(s => SessionRevocationService.Describe(s, sid)).OrderByDescending(s => s.Current).ToArray());
    }

    [HttpPost("~" + PandaAuthSessionApi.SsoRevokeOthers)]
    public async Task<IActionResult> RevokeOthers([FromBody] BrowserSessionRevokeRequest? request, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!CanManageSessions()) return Forbid();
        if (request is null || string.IsNullOrWhiteSpace(request.Subject) || string.IsNullOrWhiteSpace(request.Target) ||
            !TryGetSsoId(request.SessionId, out var sid)) return BadRequest();
        return await revocations.RevokeOthersAsync(request.Subject, sid, request.Target, cancellationToken,
            PublicSso.Enabled(configuration)) switch
        {
            null => Forbid(),
            false => NotFound(),
            true => NoContent(),
        };
    }

    private static bool TryGetSsoId(string? value, out string sid)
    {
        sid = value ?? string.Empty;
        return Guid.TryParseExact(sid, "N", out _);
    }

    private static bool TryGetSessionId(string? value, out string sessionId)
    {
        sessionId = value ?? string.Empty;
        return !string.IsNullOrWhiteSpace(sessionId) && sessionId.Length <= 256;
    }
}
