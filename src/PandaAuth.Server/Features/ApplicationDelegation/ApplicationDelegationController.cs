using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Features.ApplicationQualifications;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.ApplicationDelegation;

[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = ApplicationDelegationRequirement.Policy)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed partial class ApplicationDelegationController(
    PandaAuthDbContext db,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    MfaOperationGrantService mfaGrants,
    LoginRateLimiter rateLimiter) : Controller
{
    private string Actor => User.GetClaim(Claims.Subject) ?? string.Empty;

    [HttpGet("~" + PandaAuthApplicationDelegationApi.Session)]
    public async Task<IActionResult> Session([FromQuery] string? applicationKey, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 }) return BadRequest();
        var application = await OwnedApplications().AsNoTracking()
            .SingleOrDefaultAsync(item => item.Key == applicationKey, ct);
        if (application is null) return StatusCode(403);

        var roles = await GrantableRoles(applicationKey).OrderBy(role => role.RoleKey)
            .Select(role => new ApplicationDelegationRole(role.RoleKey, role.DisplayName)).ToListAsync(ct);
        var ordinaryRoles = await OrdinaryRoles(applicationKey).OrderBy(role => role.RoleKey)
            .Select(role => new ApplicationDelegationRoleDefinition(role.RoleKey, role.DisplayName, role.Description, role.Resources.Any()))
            .ToListAsync(ct);
        return Ok(new ApplicationDelegationSession(application.Key, application.DisplayName, application.AdminUrl, application.Status, roles)
        {
            OrdinaryRoles = ordinaryRoles,
        });
    }

    [HttpGet("~" + PandaAuthApplicationDelegationApi.Account)]
    public async Task<IActionResult> Account([FromQuery] string? applicationKey, [FromQuery] string? query, CancellationToken ct)
    {
        if (applicationKey is not { Length: > 0 and <= 63 } || query?.Trim() is not { Length: > 0 and <= 256 } search
            || search.Any(char.IsControl))
            return BadRequest();
        if (!await OwnedApplications().AnyAsync(item => item.Key == applicationKey, ct))
            return StatusCode(403);

        var normalized = search.ToUpperInvariant();
        var users = await db.Users.AsNoTracking()
            .Where(user => user.Status != UserStatus.Deleted
                && (user.NormalizedUserName == normalized || user.NormalizedEmail == normalized))
            .Select(user => new { user.Id, user.UserName, Eligible = user.Status == UserStatus.Active && user.EmailConfirmed })
            .Take(2).ToListAsync(ct);
        if (users.Count != 1) return NotFound();

        var target = users[0];
        var roles = await (from grant in db.RegisteredApplicationRoleGrants
            join role in GrantableRoles(applicationKey) on grant.RoleKey equals role.RoleKey
            where grant.ApplicationKey == applicationKey && grant.Subject == target.Id
            orderby grant.RoleKey
            select grant.RoleKey).ToListAsync(ct);
        return Ok(new ApplicationDelegationAccount(target.Id, target.UserName ?? target.Id, target.Eligible, roles));
    }

    [HttpPut("~" + PandaAuthApplicationDelegationApi.RoleGrants)]
    public async Task<IActionResult> SetRoleGrant([FromBody] AdminSetApplicationRoleGrantRequest? request, CancellationToken ct)
    {
        if (request?.ExpectedQualificationId is not null || ParseChange(request) is not { } change) return BadRequest();
        var application = await AuthorizeChangeAsync(change, ct);
        if (application is null) return StatusCode(403);

        if (await MfaOperationGrantGate.ConsumeAsync(this, mfaGrants, securityEvents, Actor,
                PandaAuthApplicationDelegationApi.RoleGrantOperation, change.ApplicationKey, Parameters(change), ct) is { } denied)
            return denied;

        var result = await new ApplicationRoleGrantWriter(db, audit, HttpContext.RequestServices.GetService<ApplicationQualificationClient>()).ChangeAsync(application, change.Subject,
            change.RoleKey, change.Granted, User, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        return result switch
        {
            ApplicationRoleGrantWriter.Result.Ineligible => StatusCode(403),
            ApplicationRoleGrantWriter.Result.QualificationRequired => Problem(statusCode: 409, title: "当前账号缺少有效的应用成员资格。"),
            ApplicationRoleGrantWriter.Result.QualificationUnavailable => Problem(statusCode: 503, title: "暂时无法核验应用成员资格。"),
            ApplicationRoleGrantWriter.Result.Conflict => Problem(statusCode: 409, title: "应用已被修改，请刷新后重试。"),
            _ => NoContent(),
        };
    }

    [HttpPost("~" + PandaAuthApplicationDelegationApi.MfaGrants)]
    public async Task<IActionResult> IssueMfaGrant([FromBody] AdminGrantRequest? request, CancellationToken ct)
    {
        if (request is not { Parameters: { Count: 3 } values }
            || !MfaOperations.IsApplicationDelegationOperation(request.Operation))
            return BadRequest();

        using var ipLease = rateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var userLease = rateLimiter.AttemptMfaChallengeByUser(Actor);
        if (!ipLease.IsAcquired || !userLease.IsAcquired)
            return StatusCode(429);

        IReadOnlyDictionary<string, string?> parameters;
        if (request.Operation == PandaAuthApplicationDelegationApi.RoleGrantOperation)
        {
            if (values.GetValueOrDefault("granted") is not ("true" or "false")
                || ParseChange(new(request.TargetId, values.GetValueOrDefault("subject"), values.GetValueOrDefault("roleKey"),
                    values["granted"] == "true")) is not { } change)
                return BadRequest();
            if (await AuthorizeChangeAsync(change, ct) is null) return StatusCode(403);
            parameters = Parameters(change);
        }
        else
        {
            if (!values.ContainsKey("description") ||
                ParseDefinition(new(request.TargetId, values.GetValueOrDefault("roleKey"), values.GetValueOrDefault("displayName"),
                    values["description"])) is not { } definition)
                return BadRequest();
            if (!await WritableApplications().AnyAsync(app => app.Key == definition.ApplicationKey, ct)) return StatusCode(403);
            var denied = await GetDefinitionConflictAsync(definition, request.Operation == PandaAuthApplicationDelegationApi.CreateRoleOperation, ct);
            if (denied is not null) return denied;
            parameters = DefinitionParameters(definition);
        }

        var (grant, error) = await mfaGrants.IssueAsync(Actor, request.Operation,
            request.TargetId, parameters, request.TotpCode, request.CurrentPassword, ct);
        if (grant is null) return MfaOperationGrantGate.IssueError(error);

        await securityEvents.RecordAsync(new SecurityEventEntry(
            "mfa.grant_issued", Actor, Actor, "mfa_grant", request.TargetId, MfaClaimTypes.Totp,
            new { operation = request.Operation },
            HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), HttpContext.TraceIdentifier), ct);
        return Ok(new { grantId = grant.GrantId, expiresAt = grant.ExpiresAt });
    }

    private IQueryable<RegisteredApplication> OwnedApplications()
    {
        var actor = Actor;
        return db.RegisteredApplications.Where(application => db.RegisteredApplicationAdministrators
            .Any(assignment => assignment.ApplicationKey == application.Key && assignment.Subject == actor));
    }

    private IQueryable<RegisteredApplication> WritableApplications()
        => OwnedApplications().Where(application => application.Status != RegisteredApplication.DisabledStatus);

    private IQueryable<RegisteredApplicationRole> GrantableRoles(string appKey)
    {
        var actor = Actor;
        return OrdinaryRoles(appKey).AsNoTracking().Where(role => role.Resources.Any()
            && db.RegisteredApplicationRoleDelegations.Any(entry => entry.ApplicationKey == appKey
                && entry.Subject == actor && entry.RoleKey == role.RoleKey));
    }

    private async Task<RegisteredApplication?> AuthorizeChangeAsync(Change change, CancellationToken ct)
    {
        var application = await WritableApplications().SingleOrDefaultAsync(item => item.Key == change.ApplicationKey, ct);
        if (application is null || (change.Granted && change.Subject == Actor)
            || !await GrantableRoles(change.ApplicationKey).AnyAsync(role => role.RoleKey == change.RoleKey, ct))
            return null;
        if (change.Granted && !await db.Users.AnyAsync(user =>
                user.Id == change.Subject && user.Status == UserStatus.Active && user.EmailConfirmed, ct))
            return null;
        return application;
    }

    private static Change? ParseChange(AdminSetApplicationRoleGrantRequest? request)
        => request is { ApplicationKey: { Length: > 0 and <= 63 } key, Subject: { Length: > 0 and <= 450 } subject,
                RoleKey: { Length: > 0 and <= 63 } roleKey, Granted: bool granted }
            && !subject.Any(char.IsControl) ? new Change(key, subject, roleKey, granted) : null;

    private static Dictionary<string, string?> Parameters(Change change) => new()
    {
        ["subject"] = change.Subject, ["roleKey"] = change.RoleKey, ["granted"] = change.Granted ? "true" : "false",
    };

    private sealed record Change(string ApplicationKey, string Subject, string RoleKey, bool Granted);
}
