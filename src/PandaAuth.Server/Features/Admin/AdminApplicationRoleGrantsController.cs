using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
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

        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty, MfaOperations.AdminSetApplicationRoleGrant,
                key, new Dictionary<string, string?> { ["subject"] = subject, ["roleKey"] = roleKey, ["granted"] = granted ? "true" : "false" },
                ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([key], ct);
        if (application is null || !await db.RegisteredApplicationRoles.AnyAsync(role => role.ApplicationKey == key && role.RoleKey == roleKey, ct))
            return NotFound();
        var existing = await db.RegisteredApplicationRoleGrants.FindAsync([key, subject, roleKey], ct);
        if ((existing is not null) == granted) return NoContent();

        if (granted)
        {
            if (!await db.Users.AnyAsync(user => user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed, ct))
                return Problem(statusCode: 400, title: "请选择邮箱已确认的有效账号。");
            db.RegisteredApplicationRoleGrants.Add(new RegisteredApplicationRoleGrant
            {
                ApplicationKey = key, Subject = subject, RoleKey = roleKey,
            });
        }
        else
        {
            db.RegisteredApplicationRoleGrants.Remove(existing!);
        }

        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(User, AdminAuditAction.ApplicationSetRoleGrant,
                "application", key, new { subject, roleKey, previous = !granted, granted },
                HttpContext.Connection.RemoteIpAddress?.ToString()), ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
        catch (DbUpdateException error) when (error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationRoleGrant.PrimaryKey }
            or PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation, TableName: "panda_application_role_grants" })
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
        return NoContent();
    }
}
