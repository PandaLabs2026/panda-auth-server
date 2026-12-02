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

[RequireConfirmedEmail]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = AdminApiAuthorization.PolicyName)]
public sealed class AdminApplicationConfigurationController(
    PandaAuthDbContext db,
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService grants) : Controller
{
    [HttpGet("~" + PandaAuthAdminApi.ApplicationAdministrators)]
    public async Task<IActionResult> ListAdministrators([FromQuery] string? applicationKey, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 }
            || !await db.RegisteredApplications.AnyAsync(app => app.Key == applicationKey, ct))
            return NotFound();

        var administrators = await (from assignment in db.RegisteredApplicationAdministrators.AsNoTracking()
            join user in db.Users.AsNoTracking() on assignment.Subject equals user.Id
            where assignment.ApplicationKey == applicationKey
            orderby user.UserName, user.Id
            select new AdminApplicationAdministrator(user.Id, user.UserName ?? user.Id,
                user.Status == UserStatus.Active && user.EmailConfirmed)).ToListAsync(ct);
        return Ok(administrators);
    }

    [HttpPut("~" + PandaAuthAdminApi.ApplicationState)]
    public async Task<IActionResult> SetStatus([FromBody] AdminApplicationStateRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } key,
                Status: RegisteredApplication.EnabledStatus or RegisteredApplication.DisabledStatus })
            return Problem(statusCode: 400, title: "应用目标状态无效。");

        var next = request.Status!;
        if (await AuthorizeAsync(MfaOperations.AdminChangeApplicationStatus, key, "status", next, ct) is { } denied)
            return denied;
        var application = await db.RegisteredApplications.FindAsync([key], ct);
        if (application is null) return NotFound();

        var previous = application.Status;
        if (previous == next || (next == RegisteredApplication.DisabledStatus && previous != RegisteredApplication.EnabledStatus))
            return Problem(statusCode: 409, title: "当前应用状态不允许此操作。");

        if (next == RegisteredApplication.EnabledStatus && await CheckActivationAsync(key, ct) is { } blocker)
            return Problem(statusCode: 409, title: blocker);

        application.Status = next;
        if (await SaveAsync(application, AdminAuditAction.ApplicationChangeStatus, new { previous, status = next }, ct) is { } conflict)
            return conflict;
        return Ok(new AdminApplicationSummary(key, application.DisplayName, application.AdminUrl, next));
    }

    [HttpPost("~" + PandaAuthAdminApi.ApplicationAdministrators)]
    public Task<IActionResult> AssignAdministrator([FromBody] AdminApplicationAdministratorRequest? request, CancellationToken ct)
        => ChangeAdministratorAsync(request, assign: true, ct);

    [HttpDelete("~" + PandaAuthAdminApi.ApplicationAdministrators)]
    public Task<IActionResult> RevokeAdministrator([FromBody] AdminApplicationAdministratorRequest? request, CancellationToken ct)
        => ChangeAdministratorAsync(request, assign: false, ct);

    private async Task<IActionResult> ChangeAdministratorAsync(AdminApplicationAdministratorRequest? request, bool assign, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } key, Subject: { Length: > 0 and <= 450 } subject }
            || subject.Any(char.IsControl))
            return Problem(statusCode: 400, title: "应用管理员标识无效。");

        var operation = assign ? MfaOperations.AdminAssignApplicationAdministrator : MfaOperations.AdminRevokeApplicationAdministrator;
        if (await AuthorizeAsync(operation, key, "subject", subject, ct) is { } denied)
            return denied;
        var application = await db.RegisteredApplications.FindAsync([key], ct);
        if (application is null) return NotFound();
        var existing = await db.RegisteredApplicationAdministrators.FindAsync([key, subject], ct);

        if (assign)
        {
            if (existing is not null) return Problem(statusCode: 409, title: "此账号已是应用管理员。");
            var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(candidate => candidate.Id == subject
                && candidate.Status == UserStatus.Active && candidate.EmailConfirmed, ct);
            if (user is null) return Problem(statusCode: 400, title: "请选择邮箱已确认的有效账号。");

            db.RegisteredApplicationAdministrators.Add(new RegisteredApplicationAdministrator { ApplicationKey = key, Subject = subject });
            if (await SaveAsync(application, AdminAuditAction.ApplicationAssignAdministrator, new { subject }, ct) is { } conflict)
                return conflict;
            return StatusCode(201, new AdminApplicationAdministrator(subject, user.UserName ?? subject, true));
        }

        if (existing is null) return NotFound();
        db.RegisteredApplicationAdministrators.Remove(existing);
        if (await SaveAsync(application, AdminAuditAction.ApplicationRevokeAdministrator, new { subject }, ct) is { } error)
            return error;
        return NoContent();
    }

    private async Task<string?> CheckActivationAsync(string key, CancellationToken ct)
    {
        var bindings = await db.RegisteredApplicationBindings.AsNoTracking()
            .Where(binding => binding.ApplicationKey == key).ToListAsync(ct);
        if (!bindings.Any(binding => binding.Kind == RegisteredApplicationBinding.Client))
            return "启用前至少绑定一个 OIDC 客户端。";

        foreach (var binding in bindings)
        {
            if (binding.Kind == RegisteredApplicationBinding.Client)
            {
                var client = await applications.FindByClientIdAsync(binding.Identifier, ct);
                if (binding.Identifier is PandaAuthAdminApi.ClientId or PandaAuthApplicationDelegationApi.ClientId || client is null
                    || await applications.GetIdAsync(client, ct) != binding.ClientRecordId)
                    return "绑定的客户端已发生变化，请重新绑定。";
            }
            else if (binding.Identifier is PandaAuthAdminApi.Audience or PandaAuthApplicationDelegationApi.Audience
                || !await scopes.FindByResourceAsync(binding.Identifier, ct).AnyAsync(ct))
                return "绑定的 API 资源已发生变化，请重新绑定。";
        }

        var eligible = from assignment in db.RegisteredApplicationAdministrators
            join user in db.Users on assignment.Subject equals user.Id
            where assignment.ApplicationKey == key && user.Status == UserStatus.Active && user.EmailConfirmed
            select user.Id;
        return await eligible.AnyAsync(ct) ? null : "启用前至少指定一名有效应用管理员。";
    }

    private Task<IActionResult?> AuthorizeAsync(string operation, string key, string parameter, string value, CancellationToken ct)
        => MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
            User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty, operation, key,
            new Dictionary<string, string?> { [parameter] = value }, ct);

    private async Task<IActionResult?> SaveAsync(RegisteredApplication application, string action, object detail, CancellationToken ct)
    {
        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(User, action, "application", application.Key, detail,
                HttpContext.Connection.RemoteIpAddress?.ToString()), ct);
            return null;
        }
        catch (DbUpdateConcurrencyException)
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
        catch (DbUpdateException error) when (error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationAdministrator.PrimaryKey })
        {
            return Problem(statusCode: 409, title: "此账号已是应用管理员。");
        }
    }
}
