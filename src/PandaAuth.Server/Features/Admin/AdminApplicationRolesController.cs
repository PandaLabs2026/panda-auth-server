using System.Text.Json;
using System.Text.RegularExpressions;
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
public sealed partial class AdminApplicationRolesController(
    PandaAuthDbContext db,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService grants) : Controller
{
    [HttpGet("~" + PandaAuthAdminApi.ApplicationRoles)]
    public async Task<IActionResult> List([FromQuery] string? applicationKey, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 }
            || !await db.RegisteredApplications.AnyAsync(app => app.Key == applicationKey, ct))
            return NotFound();
        var roles = await db.RegisteredApplicationRoles.AsNoTracking()
            .Where(role => role.ApplicationKey == applicationKey).OrderBy(role => role.RoleKey)
            .Select(role => new AdminApplicationRole(role.RoleKey, role.DisplayName, role.Protected,
                role.Resources.OrderBy(resource => resource.Audience).Select(resource => resource.Audience).ToList())
                { Description = role.Description })
            .ToListAsync(ct);
        return Ok(roles);
    }

    [HttpPost("~" + PandaAuthAdminApi.ApplicationRoles)]
    public async Task<IActionResult> Create([FromBody] AdminCreateApplicationRoleRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } appKey,
                RoleKey: { Length: > 0 and <= 63 } roleKey, Protected: bool protectedRole }
            || !IsRoleKey(roleKey)
            || request.DisplayName?.Trim() is not { Length: > 0 and <= 100 } displayName
            || displayName.Any(char.IsControl) || NormalizeResources(request.Resources) is not { } resources)
            return Problem(statusCode: 400, title: "角色标识、名称或适用资源无效。");

        if (await AuthorizeAsync(MfaOperations.AdminCreateApplicationRole, appKey,
                new Dictionary<string, string?> { ["roleKey"] = roleKey, ["displayName"] = displayName,
                    ["protected"] = protectedRole ? "true" : "false", ["resources"] = JsonSerializer.Serialize(resources) }, ct)
            is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([appKey], ct);
        if (application is null) return NotFound();
        if (await db.RegisteredApplicationRoles.AnyAsync(role => role.ApplicationKey == appKey && role.RoleKey == roleKey, ct))
            return Problem(statusCode: 409, title: "应用角色标识已存在。");
        if (!await AreBoundResourcesAsync(appKey, resources, ct))
            return Problem(statusCode: 400, title: "角色只能使用当前应用已绑定的 API 资源。");

        var role = new RegisteredApplicationRole { ApplicationKey = appKey, RoleKey = roleKey, DisplayName = displayName, Protected = protectedRole };
        AddResources(role, resources);
        db.RegisteredApplicationRoles.Add(role);
        var summary = new AdminApplicationRole(roleKey, displayName, protectedRole, resources);
        if (await SaveAsync(application, AdminAuditAction.ApplicationCreateRole, summary, ct) is { } conflict)
            return conflict;
        return StatusCode(201, summary);
    }

    [HttpPut("~" + PandaAuthAdminApi.ApplicationRoles)]
    public async Task<IActionResult> ConfigureResources([FromBody] AdminConfigureApplicationRoleResourcesRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } appKey, RoleKey: { Length: > 0 and <= 63 } roleKey }
            || !IsRoleKey(roleKey) || NormalizeResources(request.Resources) is not { } resources)
            return Problem(statusCode: 400, title: "角色标识或适用资源无效。");

        if (await AuthorizeAsync(MfaOperations.AdminConfigureApplicationRoleResources, appKey,
            new Dictionary<string, string?> { ["roleKey"] = roleKey, ["resources"] = JsonSerializer.Serialize(resources) }, ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([appKey], ct);
        var role = await db.RegisteredApplicationRoles.Include(item => item.Resources)
            .SingleOrDefaultAsync(item => item.ApplicationKey == appKey && item.RoleKey == roleKey, ct);
        if (application is null || role is null) return NotFound();
        if (role.Resources.Count != 0)
            return Problem(statusCode: 409, title: "角色已配置适用资源。");
        if (!await AreBoundResourcesAsync(appKey, resources, ct))
            return Problem(statusCode: 400, title: "角色只能使用当前应用已绑定的 API 资源。");

        AddResources(role, resources);
        if (await SaveAsync(application, AdminAuditAction.ApplicationConfigureRoleResources, new { roleKey, resources }, ct) is { } conflict)
            return conflict;
        return NoContent();
    }

    [HttpDelete("~" + PandaAuthAdminApi.ApplicationRoles)]
    public async Task<IActionResult> Delete([FromBody] AdminDeleteApplicationRoleRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } appKey, RoleKey: { Length: > 0 and <= 63 } roleKey })
            return Problem(statusCode: 400, title: "应用角色标识无效。");
        if (await AuthorizeAsync(MfaOperations.AdminDeleteApplicationRole, appKey,
                new Dictionary<string, string?> { ["roleKey"] = roleKey }, ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([appKey], ct);
        var role = await db.RegisteredApplicationRoles.FindAsync([appKey, roleKey], ct);
        if (application is null || role is null) return NotFound();

        var scopes = await db.RegisteredApplicationRoleResources.AsNoTracking()
            .Where(resource => resource.ApplicationKey == appKey && resource.RoleKey == roleKey)
            .OrderBy(resource => resource.Audience).Select(resource => resource.Audience).ToListAsync(ct);
        db.RegisteredApplicationRoles.Remove(role);
        var previous = new AdminApplicationRole(role.RoleKey, role.DisplayName, role.Protected, scopes) { Description = role.Description };
        if (await SaveAsync(application, AdminAuditAction.ApplicationDeleteRole, previous, ct) is { } conflict)
            return conflict;
        return NoContent();
    }

    [HttpGet("~" + PandaAuthAdminApi.ApplicationRoleDelegations)]
    public async Task<IActionResult> ListDelegations([FromQuery] string? applicationKey, [FromQuery] string? subject, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 } || subject is not { Length: > 0 and <= 450 }
            || !await db.RegisteredApplicationAdministrators.AnyAsync(assignment =>
                assignment.ApplicationKey == applicationKey && assignment.Subject == subject, ct))
            return NotFound();
        var keys = await db.RegisteredApplicationRoleDelegations.AsNoTracking()
            .Where(delegation => delegation.ApplicationKey == applicationKey && delegation.Subject == subject)
            .OrderBy(delegation => delegation.RoleKey).Select(delegation => delegation.RoleKey).ToListAsync(ct);
        return Ok(keys);
    }

    [HttpPut("~" + PandaAuthAdminApi.ApplicationRoleDelegations)]
    public async Task<IActionResult> SetDelegation([FromBody] AdminSetApplicationRoleDelegationRequest? request, CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } appKey, Subject: { Length: > 0 and <= 450 } subject,
                RoleKey: { Length: > 0 and <= 63 } roleKey, Allowed: bool allowed } || subject.Any(char.IsControl))
            return Problem(statusCode: 400, title: "角色委派参数无效。");
        if (await AuthorizeAsync(MfaOperations.AdminSetApplicationRoleDelegation, appKey,
                new Dictionary<string, string?> { ["roleKey"] = roleKey, ["subject"] = subject, ["allowed"] = allowed ? "true" : "false" }, ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([appKey], ct);
        var role = await db.RegisteredApplicationRoles.FindAsync([appKey, roleKey], ct);
        if (application is null || role is null || !await db.RegisteredApplicationAdministrators
                .AnyAsync(assignment => assignment.ApplicationKey == appKey && assignment.Subject == subject, ct))
            return NotFound();
        if (allowed && !await db.RegisteredApplicationRoleResources.AnyAsync(resource =>
                resource.ApplicationKey == appKey && resource.RoleKey == roleKey, ct))
            return Problem(statusCode: 409, title: "请先为应用角色配置适用 API 资源。");
        if (allowed && role.Protected)
            return Problem(statusCode: 409, title: "受保护的应用角色不可委派。");
        if (allowed && !await db.Users.AnyAsync(user => user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed, ct))
            return Problem(statusCode: 409, title: "请选择邮箱已确认的有效账号。");

        var current = await db.RegisteredApplicationRoleDelegations.FindAsync([appKey, subject, roleKey], ct);
        if ((current is not null) == allowed) return NoContent();
        if (current is not null)
            db.RegisteredApplicationRoleDelegations.Remove(current);
        else
            db.RegisteredApplicationRoleDelegations.Add(new RegisteredApplicationRoleDelegation
            {
                ApplicationKey = appKey, Subject = subject, RoleKey = roleKey,
            });
        if (await SaveAsync(application, AdminAuditAction.ApplicationSetRoleDelegation, new { subject, roleKey, allowed }, ct) is { } conflict)
            return conflict;
        return NoContent();
    }

    private Task<IActionResult?> AuthorizeAsync(string operation, string key, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
        => MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
            User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty, operation, key, parameters, ct);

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
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationRole.PrimaryKey or RegisteredApplicationRoleDelegation.PrimaryKey or RegisteredApplicationRoleResource.PrimaryKey }
            or PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation, ConstraintName: RegisteredApplicationRoleResource.BindingForeignKey })
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
    }

    private static string[]? NormalizeResources(IReadOnlyList<string?>? requested)
    {
        if (requested is not { Count: > 0 and <= 64 } || requested.Any(resource => resource is not { Length: > 0 and <= 512 }
                || resource.Trim() != resource || resource.Any(char.IsControl)))
            return null;
        return requested.Select(resource => resource!).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
    }

    private async Task<bool> AreBoundResourcesAsync(string appKey, string[] resources, CancellationToken ct)
        => await db.RegisteredApplicationBindings.CountAsync(binding => binding.ApplicationKey == appKey
            && binding.Kind == RegisteredApplicationBinding.Resource && resources.Contains(binding.Identifier), ct) == resources.Length;

    private static void AddResources(RegisteredApplicationRole role, string[] resources)
        => role.Resources.AddRange(resources.Select(audience => new RegisteredApplicationRoleResource
        {
            ApplicationKey = role.ApplicationKey, RoleKey = role.RoleKey, Audience = audience,
        }));

    internal static bool IsRoleKey(string roleKey) => RoleKeyPattern().IsMatch(roleKey);

    [GeneratedRegex(@"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex RoleKeyPattern();
}
