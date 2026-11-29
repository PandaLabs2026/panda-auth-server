using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme, Policy = AdminApiAuthorization.PolicyName)]
[Route(PandaAuthAdminApi.TenantTotpPolicy)]
public sealed class AdminTenantTotpController(
    TenantTotpPolicyService policy,
    MfaOperationGrantService grants,
    SecurityEventWriter audit) : Controller
{
    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
        => Ok(ViewOf(await policy.ReadAsync(cancellationToken)));

    [HttpPut]
    public async Task<IActionResult> Put([FromBody] AdminTenantTotpPolicyRequest? request, CancellationToken cancellationToken)
    {
        if (request is not { Required: { } required, Revision: > 0 })
            return BadRequest();
        var actor = User.GetClaim(OpenIddictConstants.Claims.Subject);
        if (string.IsNullOrEmpty(actor))
            return StatusCode(StatusCodes.Status403Forbidden);

        var before = await policy.ReadAsync(cancellationToken);
        if (before.Mode == TenantTotpMode.Legacy || before.Tenant is null)
            return NotFound();
        if (before.Revision != request.Revision)
            return Conflict(new { title = "租户两步验证策略已变化，请重新读取。" });

        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, audit, actor, MfaOperations.AdminUpdateTenantTotp,
            before.Tenant, new Dictionary<string, string?>
            {
                ["revision"] = request.Revision.ToString(CultureInfo.InvariantCulture),
                ["required"] = required ? "true" : "false",
            }, cancellationToken) is { } denied)
            return denied;

        var updated = await policy.SetRequiredAsync(actor, request.Revision, required, cancellationToken);
        return updated is null
            ? Conflict(new { title = "租户两步验证策略或管理员权限已变化，请重新读取。" })
            : Ok(ViewOf(updated));
    }

    private static AdminTenantTotpPolicy ViewOf(TenantTotpPolicy state)
        => new(state.Mode != TenantTotpMode.Legacy, state.Mode == TenantTotpMode.Required, state.Revision);
}
