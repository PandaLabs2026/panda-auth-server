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

[Route("~" + PandaAuthAdminApi.ApplicationBindings)]
[RequireConfirmedEmail]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = AdminApiAuthorization.PolicyName)]
public sealed class AdminApplicationBindingsController(
    PandaAuthDbContext db,
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService grants) : Controller
{
    [HttpGet]
    public async Task<IActionResult> List([FromQuery] string? applicationKey, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 }
            || !await db.RegisteredApplications.AnyAsync(app => app.Key == applicationKey, ct))
            return NotFound();

        var items = await db.RegisteredApplicationBindings.AsNoTracking()
            .Where(binding => binding.ApplicationKey == applicationKey)
            .OrderBy(binding => binding.Kind).ThenBy(binding => binding.Identifier)
            .Select(binding => new AdminApplicationBinding(binding.Kind, binding.Identifier))
            .ToListAsync(ct);
        return Ok(items);
    }

    [HttpPost]
    public Task<IActionResult> Bind([FromBody] AdminChangeApplicationBindingRequest? request, CancellationToken ct)
        => ChangeAsync(request, add: true, ct);

    [HttpDelete]
    public Task<IActionResult> Unbind([FromBody] AdminChangeApplicationBindingRequest? request, CancellationToken ct)
        => ChangeAsync(request, add: false, ct);

    private async Task<IActionResult> ChangeAsync(AdminChangeApplicationBindingRequest? request, bool add,
        CancellationToken ct)
    {
        if (request is not { ApplicationKey: { Length: > 0 and <= 63 } key,
                Kind: RegisteredApplicationBinding.Client or RegisteredApplicationBinding.Resource,
                Identifier: { Length: > 0 and <= 512 } identifier }
            || identifier.Trim() != identifier || identifier.Any(char.IsControl))
            return Problem(statusCode: 400, title: "绑定类型或标识无效。");

        var kind = request.Kind!;
        var operation = add ? MfaOperations.AdminBindApplication : MfaOperations.AdminUnbindApplication;
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty, operation, key,
                new Dictionary<string, string?> { ["kind"] = kind, ["identifier"] = identifier }, ct) is { } denied)
            return denied;

        var application = await db.RegisteredApplications.FindAsync([key], ct);
        if (application is null) return NotFound();
        if (application.Status == RegisteredApplication.EnabledStatus)
            return Problem(statusCode: 409, title: "请先停用应用再调整绑定。");

        var binding = await db.RegisteredApplicationBindings.FindAsync([kind, identifier], ct);
        var summary = new AdminApplicationBinding(kind, identifier);
        if (add)
        {
            if (binding is not null) return Problem(statusCode: 409, title: "客户端或资源已绑定。");
            var clientRecordId = default(string);
            if (kind == RegisteredApplicationBinding.Client)
            {
                if (identifier is PandaAuthAdminApi.ClientId or PandaAuthApplicationDelegationApi.ClientId)
                    return Problem(statusCode: 400, title: "系统管理客户端和资源不可绑定。");
                var client = await applications.FindByClientIdAsync(identifier, ct);
                clientRecordId = client is null ? null : await applications.GetIdAsync(client, ct);
                if (string.IsNullOrEmpty(clientRecordId))
                    return Problem(statusCode: 400, title: "客户端或 API 资源尚未登记。");
            }
            else
            {
                if (identifier is PandaAuthAdminApi.Audience or PandaAuthApplicationDelegationApi.Audience)
                    return Problem(statusCode: 400, title: "系统管理客户端和资源不可绑定。");
                if (!await scopes.FindByResourceAsync(identifier, ct).AnyAsync(ct))
                    return Problem(statusCode: 400, title: "客户端或 API 资源尚未登记。");
            }

            db.RegisteredApplicationBindings.Add(new RegisteredApplicationBinding
            {
                ApplicationKey = key, Kind = kind, Identifier = identifier, ClientRecordId = clientRecordId,
            });
        }
        else
        {
            if (binding?.ApplicationKey != key) return NotFound();
            if (kind == RegisteredApplicationBinding.Resource
                && await db.RegisteredApplicationRoleResources.AnyAsync(roleResource =>
                    roleResource.ApplicationKey == key && roleResource.Audience == identifier, ct))
                return Problem(statusCode: 409, title: "此资源仍被应用角色使用。");
            db.RegisteredApplicationBindings.Remove(binding);
        }

        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(User,
                add ? AdminAuditAction.ApplicationBind : AdminAuditAction.ApplicationUnbind,
                "application", key, summary, HttpContext.Connection.RemoteIpAddress?.ToString()), ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。");
        }
        catch (DbUpdateException error) when (add && error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationBinding.PrimaryKey })
        {
            return Problem(statusCode: 409, title: "客户端或资源已绑定。");
        }

        catch (DbUpdateException error) when (!add && error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.ForeignKeyViolation, ConstraintName: RegisteredApplicationRoleResource.BindingForeignKey })
        {
            return Problem(statusCode: 409, title: "此资源仍被应用角色使用。");
        }

        return add ? StatusCode(201, summary) : NoContent();
    }
}
