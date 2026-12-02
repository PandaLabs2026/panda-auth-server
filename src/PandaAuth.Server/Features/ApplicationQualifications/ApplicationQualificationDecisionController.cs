using System.Data.Common;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.ApplicationQualifications;

[ApiController]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class ApplicationQualificationDecisionController(PandaAuthDbContext db) : ControllerBase
{
    [HttpPost("~" + PandaAuthApplicationQualificationApi.DecisionRoute)]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Decide(string instanceKey, [FromBody] ApplicationQualificationDecisionRequest? request,
        CancellationToken ct)
    {
        var registry = HttpContext.RequestServices.GetRequiredService<ApplicationQualificationRegistry>();
        var binding = registry.ForInstance(instanceKey);
        if (binding is null || User.GetAudiences() is not [var audience] || audience != binding.DecisionAudience
            || User.GetScopes() is not [var scope] || scope != binding.DecisionScope
            || User.GetClaims(Claims.Issuer) is not [var issuer] || issuer != registry.Issuer!.AbsoluteUri
            || User.GetClaims(PandaAuthClaims.SubjectType) is not [PandaAuthClaims.SubjectTypes.Machine]
            || !IsCaller(User.GetClaims(Claims.Subject), binding.DecisionClientId)
            || !IsCaller(User.GetClaims(Claims.ClientId), binding.DecisionClientId)
            || !IsCaller(User.GetPresenters(), binding.DecisionClientId))
            return StatusCode(403);

        if (request is not { Subject: { Length: > 0 and <= 450 } subject, QualificationId: Guid qualification } ||
            qualification == Guid.Empty || subject.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return BadRequest();

        var fingerprint = registry.Fingerprint(binding);
        try
        {
            var allowed = await (
                from grant in db.RegisteredApplicationRoleGrants.AsNoTracking()
                join application in db.RegisteredApplications on grant.ApplicationKey equals application.Key
                join role in db.RegisteredApplicationRoles on new { grant.ApplicationKey, grant.RoleKey }
                    equals new { role.ApplicationKey, role.RoleKey }
                join user in db.Users on grant.Subject equals user.Id
                where application.Key == binding.ApplicationKey && application.Status == RegisteredApplication.EnabledStatus
                    && role.RoleKey == binding.RoleKey && role.Protected && role.Resources.Any()
                    && user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed
                    && grant.QualificationId == qualification && grant.QualificationProvider == fingerprint
                select grant.Subject).AnyAsync(ct);
            return Ok(new ApplicationQualificationDecision(allowed));
        }
        catch (DbException)
        {
            return StatusCode(503);
        }
    }

    private static bool IsCaller(System.Collections.Immutable.ImmutableArray<string> claims, string expected)
        => claims is [var actual] && actual == expected;
}
