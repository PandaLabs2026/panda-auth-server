using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.ApplicationAccess;

[ApiController]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class TenantApplicationAdminDecisionController(
    IOptions<AuthOptions> options, TenantApplicationAdminGrantService grants) : ControllerBase
{
    [HttpPost(PandaAuthTenantApplicationAdminApi.DecisionTemplate)]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Decide(string instanceKey, TenantApplicationAdminDecisionRequest request, CancellationToken ct)
    {
        var auth = options.Value;
        var registration = auth.TenantApplicationAdmin.Decision;
        if (!Request.IsHttps
            || !auth.TenantRouting.Enabled
            || DedicatedTenantScope.Resolve(auth, auth.TenantApplicationAdmin.DedicatedTenant) is not { } tenant
            || !Uri.TryCreate(registration.Origin, UriKind.Absolute, out var origin) || origin.Scheme != Uri.UriSchemeHttps
            || origin.AbsolutePath != "/" || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0
            || !string.Equals(Request.Host.Host, origin.Host, StringComparison.OrdinalIgnoreCase)
            || (Request.Host.Port ?? 443) != origin.Port
            || registration.InstanceKey != instanceKey || !auth.TenantApplicationAdmin.Applications.Keys.Contains(instanceKey, StringComparer.Ordinal)
            || string.IsNullOrWhiteSpace(registration.ClientId))
            return NotFound();

        if (Request.Headers.ContainsKey("Cookie") || Request.Headers.Authorization.Count != 1)
            return Unauthenticated();

        var authentication = await HttpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authentication.Succeeded || authentication.Principal is not { } caller)
            return Unauthenticated();

        if (caller.GetClaims(Claims.Issuer) is not [var issuer] || issuer != auth.Issuer
            || caller.GetClaims(PandaAuthClaims.SubjectType) is not [PandaAuthClaims.SubjectTypes.Machine]
            || caller.GetClaims(Claims.Subject) is not [var subject] || subject != registration.ClientId
            || caller.GetClaims(Claims.ClientId) is not [var client] || client != registration.ClientId
            || caller.GetAudiences() is not [PandaAuthTenantApplicationAdminApi.DecisionAudience]
            || caller.GetScopes() is not [PandaAuthTenantApplicationAdminApi.DecisionScope])
            return StatusCode(StatusCodes.Status403Forbidden);

        if (request.QualificationId == Guid.Empty || !TenantApplicationAdminOptions.IsSubject(request.Subject))
            return BadRequest();

        var allowed = await grants.IsAllowedAsync(new(tenant, instanceKey, request.Subject), request.QualificationId, ct);
        return Ok(new { allowed });
    }

    private IActionResult Unauthenticated()
    {
        Response.Headers.WWWAuthenticate = "Bearer";
        return Unauthorized();
    }
}
