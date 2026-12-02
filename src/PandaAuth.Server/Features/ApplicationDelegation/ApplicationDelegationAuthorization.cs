using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.ApplicationDelegation;

internal sealed class ApplicationDelegationRequirement : IAuthorizationRequirement
{
    public const string Policy = "application-delegation-api";

    internal static bool HasResource(ClaimsPrincipal principal)
        => principal.Identity?.IsAuthenticated == true
           && principal.GetClaim(PandaAuthClaims.SubjectType) == PandaAuthClaims.SubjectTypes.Human
           && principal.GetAudiences() is [PandaAuthApplicationDelegationApi.Audience]
           && principal.HasScope(PandaAuthApplicationDelegationApi.Scope)
           && principal.GetPresenters() is [PandaAuthApplicationDelegationApi.ClientId];
}

internal sealed class ApplicationDelegationHandler(UserService users, PandaAuthDbContext db)
    : AuthorizationHandler<ApplicationDelegationRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, ApplicationDelegationRequirement requirement)
    {
        if (!ApplicationDelegationRequirement.HasResource(context.User)) return;
        var subject = context.User.GetClaim(Claims.Subject);
        if (string.IsNullOrEmpty(subject)) return;
        var user = await users.FindByIdAsync(subject);
        if (user is not { Status: UserStatus.Active, EmailConfirmed: true }
            || !AccountSecurityVersion.Matches(context.User, user))
            return;
        var ct = context.Resource is HttpContext http ? http.RequestAborted : CancellationToken.None;
        if (await db.TotpFactors.AnyAsync(factor => factor.UserId == subject && factor.RevokedAt == null && factor.ConfirmedAt != null, ct))
            context.Succeed(requirement);
    }
}
