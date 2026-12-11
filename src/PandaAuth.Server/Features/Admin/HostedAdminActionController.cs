using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;

namespace PandaAuth.Server.Features.Admin;

public sealed class HostedAdminActionController(HostedAdminActionTickets tickets) : Controller
{
    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
        Policy = AdminApiAuthorization.PolicyName)]
    [HttpPost("~/admin-api/hosted-actions")]
    [RequestSizeLimit(8192)]
    public IActionResult Prepare([FromBody] HostedAdminActionRequest? request)
    {
        Response.Headers.CacheControl = "no-store";
        if (!tickets.AdmitWorkspace(HttpContext)) return NotFound();
        return request is not null && tickets.Issue(User, request) is { } ticket
            ? Ok(new { ticket })
            : BadRequest();
    }

    [AllowAnonymous]
    [HttpGet("~/account/security/admin-action/details")]
    public async Task<IActionResult> Details()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        var values = Request.Headers["X-Panda-Admin-Action"];
        if (values.Count != 1) return Unauthorized();
        var browser = await HttpContext.AuthenticateAsync(LoginSessionService.Scheme);
        if (!browser.Succeeded || browser.Principal is null || tickets.Read(browser.Principal, values[0]) is not { } action)
            return Unauthorized();

        return Ok(new
        {
            action.Operation,
            action.TargetId,
            action.Roles,
            passwordRequired = MfaOperations.RequiresPassword(action.Operation),
        });
    }
}
