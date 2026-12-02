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

[Route("~" + PandaAuthAdminApi.Applications)]
[RequireConfirmedEmail]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = AdminApiAuthorization.PolicyName)]
public sealed partial class AdminApplicationsController(
    PandaAuthDbContext db,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService grants) : Controller
{
    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int? page, [FromQuery] int? pageSize,
        CancellationToken cancellationToken)
    {
        var pageNumber = Math.Max(page ?? 1, 1);
        var size = Math.Clamp(pageSize ?? 20, 1, 50);
        var applications = db.RegisteredApplications.AsNoTracking();
        var total = await applications.CountAsync(cancellationToken);
        var items = await applications.OrderBy(application => application.Key)
            .Skip(PaginationOffset.Calculate(pageNumber, size)).Take(size)
            .Select(application => new AdminApplicationSummary(
                application.Key, application.DisplayName, application.AdminUrl, application.Status))
            .ToListAsync(cancellationToken);

        return Ok(new AdminPageResult<AdminApplicationSummary>(items, total, pageNumber, size));
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] AdminCreateApplicationRequest? request,
        CancellationToken cancellationToken)
    {
        if (request?.Key is not { Length: > 0 and <= 63 } key || !ApplicationKey().IsMatch(key))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "应用标识须由小写字母、数字和单个连字符组成，并以字母开头。");

        if (request.DisplayName?.Trim() is not { Length: > 0 and <= 100 } displayName || displayName.Any(char.IsControl))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "应用名称须为 1 至 100 个字符。");

        if (request.AdminUrl is not { Length: > 0 and <= 2048 } adminUrl
            || !Uri.TryCreate(adminUrl, UriKind.Absolute, out var uri)
            || !uri.IsWellFormedOriginalString()
            || uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrEmpty(uri.Host)
            || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0)
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "应用 Admin 地址须为不含凭据、查询参数或片段的绝对 HTTPS URL。");

        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.GetClaim(OpenIddictConstants.Claims.Subject) ?? string.Empty,
                MfaOperations.AdminCreateApplication, key,
                new Dictionary<string, string?> { ["displayName"] = request.DisplayName, ["adminUrl"] = adminUrl },
                cancellationToken) is { } denied)
        {
            return denied;
        }

        if (await db.RegisteredApplications.AnyAsync(application => application.Key == key, cancellationToken))
            return DuplicateKey();

        var application = new RegisteredApplication { Key = key, DisplayName = displayName, AdminUrl = adminUrl };
        db.RegisteredApplications.Add(application);
        var summary = new AdminApplicationSummary(key, displayName, adminUrl, application.Status);
        try
        {
            // The audit writer saves both the draft and the audit entry through this scoped context.
            await audit.RecordAsync(AdminAuditing.Entry(User, AdminAuditAction.ApplicationCreate,
                "application", key, summary, HttpContext.Connection.RemoteIpAddress?.ToString()), cancellationToken);
        }
        catch (DbUpdateException error) when (error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplication.PrimaryKey })
        {
            return DuplicateKey();
        }

        return StatusCode(StatusCodes.Status201Created, summary);
    }

    private ObjectResult DuplicateKey()
        => Problem(statusCode: StatusCodes.Status409Conflict, title: "应用标识已存在。");

    [GeneratedRegex(@"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex ApplicationKey();
}
