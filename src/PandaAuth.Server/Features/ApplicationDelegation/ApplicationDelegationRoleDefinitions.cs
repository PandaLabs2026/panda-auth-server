using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.ApplicationDelegation;

public sealed partial class ApplicationDelegationController
{
    [HttpPost("~" + PandaAuthApplicationDelegationApi.RoleDefinitions)]
    public Task<IActionResult> CreateRole([FromBody] ApplicationDelegationRoleDefinitionRequest? request, CancellationToken ct)
        => ChangeDefinitionAsync(request, create: true, ct);

    [HttpPatch("~" + PandaAuthApplicationDelegationApi.RoleDefinitions)]
    public Task<IActionResult> EditRole([FromBody] ApplicationDelegationRoleDefinitionRequest? request, CancellationToken ct)
        => ChangeDefinitionAsync(request, create: false, ct);

    private async Task<IActionResult> ChangeDefinitionAsync(ApplicationDelegationRoleDefinitionRequest? request, bool create, CancellationToken ct)
    {
        if (ParseDefinition(request) is not { } definition) return BadRequest();
        var application = await WritableApplications().SingleOrDefaultAsync(app => app.Key == definition.ApplicationKey, ct);
        if (application is null) return StatusCode(403);
        if (await GetDefinitionConflictAsync(definition, create, ct) is { } conflict) return conflict;

        var operation = create ? PandaAuthApplicationDelegationApi.CreateRoleOperation : PandaAuthApplicationDelegationApi.EditRoleOperation;
        if (await MfaOperationGrantGate.ConsumeAsync(this, mfaGrants, securityEvents, Actor,
                operation, definition.ApplicationKey, DefinitionParameters(definition), ct) is { } denied)
            return denied;

        object detail = new { definition.RoleKey, definition.DisplayName, definition.Description };
        if (create)
        {
            db.RegisteredApplicationRoles.Add(new RegisteredApplicationRole
            {
                ApplicationKey = definition.ApplicationKey,
                RoleKey = definition.RoleKey,
                DisplayName = definition.DisplayName,
                Description = definition.Description,
            });
        }
        else
        {
            var role = await OrdinaryRoles(application.Key).SingleOrDefaultAsync(item => item.RoleKey == definition.RoleKey, ct);
            if (role is null) return StatusCode(403);
            if (role.DisplayName == definition.DisplayName && role.Description == definition.Description) return NoContent();
            detail = new
            {
                definition.RoleKey,
                previous = new { role.DisplayName, role.Description },
                current = new { definition.DisplayName, definition.Description },
            };
            role.DisplayName = definition.DisplayName;
            role.Description = definition.Description;
        }

        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(User, create ? AdminAuditAction.ApplicationCreateRole : AdminAuditAction.ApplicationEditRole,
                "application", application.Key, detail, HttpContext.Connection.RemoteIpAddress?.ToString()), ct);
            return create ? StatusCode(201, new ApplicationDelegationRoleDefinition(definition.RoleKey,
                definition.DisplayName, definition.Description, false)) : NoContent();
        }
        catch (DbUpdateConcurrencyException)
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
        catch (DbUpdateException error) when (error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationRole.PrimaryKey })
        {
            return Problem(statusCode: 409, title: "应用角色标识已存在。");
        }
    }

    private IQueryable<RegisteredApplicationRole> OrdinaryRoles(string appKey)
        => db.RegisteredApplicationRoles.Where(role => role.ApplicationKey == appKey && !role.Protected);

    private async Task<IActionResult?> GetDefinitionConflictAsync(RoleDefinition definition, bool create, CancellationToken ct)
    {
        if (!create)
            return await OrdinaryRoles(definition.ApplicationKey).AnyAsync(item => item.RoleKey == definition.RoleKey, ct)
                ? null : StatusCode(403);

        return await db.RegisteredApplicationRoles.AnyAsync(item =>
            item.ApplicationKey == definition.ApplicationKey && item.RoleKey == definition.RoleKey, ct)
            ? Problem(statusCode: 409, title: "应用角色标识已存在。") : null;
    }

    private static RoleDefinition? ParseDefinition(ApplicationDelegationRoleDefinitionRequest? request)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } key, RoleKey: { Length: > 0 and <= 63 } roleKey }
            || !AdminApplicationRolesController.IsRoleKey(roleKey)
            || request.DisplayName?.Trim() is not { Length: > 0 and <= 100 } name || name.Any(char.IsControl))
            return null;

        var description = request.Description?.Trim();
        if (description is { Length: > 300 } || description?.Any(char.IsControl) == true)
            return null;
        return new RoleDefinition(key, roleKey, name, string.IsNullOrEmpty(description) ? null : description);
    }

    private static Dictionary<string, string?> DefinitionParameters(RoleDefinition definition) => new()
    {
        ["roleKey"] = definition.RoleKey,
        ["displayName"] = definition.DisplayName,
        ["description"] = definition.Description,
    };

    private sealed record RoleDefinition(string ApplicationKey, string RoleKey, string DisplayName, string? Description);
}
