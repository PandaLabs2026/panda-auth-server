using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Features.ApplicationQualifications;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

[Route("~" + PandaAuthAdminApi.ApplicationRoleGrants)]
[RequireConfirmedEmail]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = AdminApiAuthorization.PolicyName)]
public sealed class AdminApplicationRoleGrantsController(
    PandaAuthDbContext db,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService grants) : Controller
{
    [HttpGet]
    public async Task<IActionResult> List([FromQuery] string? applicationKey, [FromQuery] string? subject, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 } || subject is not { Length: > 0 and <= 450 }
            || !await db.RegisteredApplications.AnyAsync(app => app.Key == applicationKey, ct)
            || !await db.Users.AnyAsync(user => user.Id == subject, ct))
            return NotFound();

        var keys = await db.RegisteredApplicationRoleGrants.AsNoTracking()
            .Where(grant => grant.ApplicationKey == applicationKey && grant.Subject == subject)
            .OrderBy(grant => grant.RoleKey).Select(grant => grant.RoleKey).ToListAsync(ct);
        return Ok(keys);
    }

    [HttpPut]
    public async Task<IActionResult> Set([FromBody] AdminSetApplicationRoleGrantRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } key, Subject: { Length: > 0 and <= 450 } subject,
                RoleKey: { Length: > 0 and <= 63 } roleKey, Granted: bool granted }
            || subject.Any(char.IsControl))
            return Problem(statusCode: 400, title: "角色授予参数无效。");

        var expectedQualification = request.ExpectedQualificationId;
        if (expectedQualification is not null && (!granted || expectedQualification == Guid.Empty))
            return Problem(statusCode: 400, title: "预期资格仅适用于授予操作，且必须为非空 UUID。");

        var parameters = new Dictionary<string, string?> { ["subject"] = subject, ["roleKey"] = roleKey, ["granted"] = granted ? "true" : "false" };
        if (expectedQualification is { } qualification)
            parameters["expectedQualificationId"] = qualification.ToString("D");
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty, MfaOperations.AdminSetApplicationRoleGrant,
                key, parameters, ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([key], ct);
        if (application is null || !await db.RegisteredApplicationRoles.AnyAsync(role => role.ApplicationKey == key && role.RoleKey == roleKey, ct))
            return NotFound();
        if (granted && !await db.RegisteredApplicationRoleResources.AnyAsync(resource =>
                resource.ApplicationKey == key && resource.RoleKey == roleKey, ct))
            return Problem(statusCode: 409, title: "请先为应用角色配置适用 API 资源。");
        var result = await new ApplicationRoleGrantWriter(db, audit, HttpContext.RequestServices.GetService<ApplicationQualificationClient>()).ChangeAsync(application,
            subject, roleKey, granted, User, HttpContext.Connection.RemoteIpAddress?.ToString(), ct, expectedQualification);
        return result switch
        {
            ApplicationRoleGrantWriter.Result.Ineligible => Problem(statusCode: 400, title: "请选择邮箱已确认的有效账号。"),
            ApplicationRoleGrantWriter.Result.QualificationRequired => Problem(statusCode: 409, title: "当前账号缺少有效的应用成员资格。"),
            ApplicationRoleGrantWriter.Result.QualificationChanged => Problem(statusCode: 409, title: "当前角色或成员资格与预期不匹配，请重新核对。"),
            ApplicationRoleGrantWriter.Result.QualificationUnavailable => Problem(statusCode: 503, title: "暂时无法核验应用成员资格。"),
            ApplicationRoleGrantWriter.Result.Conflict => Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。"),
            _ => NoContent(),
        };
    }
}
