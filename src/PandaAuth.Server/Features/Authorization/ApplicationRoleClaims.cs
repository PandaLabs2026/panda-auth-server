using System.Globalization;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.ApplicationQualifications;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Authorization;

internal sealed class ApplicationRoleClaims(PandaAuthDbContext db, IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes, ApplicationQualificationRegistry qualifications)
{
    internal const string ClientRecordClaim = "panda:application_role_client_record";
    private static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(10);

    public async Task AddAsync(ClaimsPrincipal principal, ClaimsPrincipal ticket, OpenIddictRequest request, string subject,
        CancellationToken ct)
    {
        var requestedScopes = request.GetScopes();
        if ((!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            || !principal.HasScope(Scopes.Roles)
            || (requestedScopes.Length > 0 && !request.HasScope(Scopes.Roles))
            || ticket.GetPresenters() is not [var clientId]
            || string.IsNullOrEmpty(clientId)
            || (request.ClientId is not null && request.ClientId != clientId))
            return;

        var audiences = principal.GetResources().Distinct(StringComparer.Ordinal).ToArray();
        var approved = ticket.GetResources().ToHashSet(StringComparer.Ordinal);
        if (audiences.Length == 0 || !audiences.All(approved.Contains)
            || audiences.Any(audience => audience is PandaAuthAdminApi.Audience or PandaAuthApplicationDelegationApi.Audience))
            return;

        if (requestedScopes.Length > 0)
        {
            var requestedAudiences = await scopes.ListResourcesAsync(requestedScopes, ct).ToListAsync(ct);
            if (!requestedAudiences.ToHashSet(StringComparer.Ordinal).SetEquals(audiences)) return;
        }

        var client = await applications.FindByClientIdAsync(clientId, ct);
        var clientRecordId = client is null ? null : await applications.GetIdAsync(client, ct);
        if (client is null || string.IsNullOrEmpty(clientRecordId)) return;

        var roles = await GetCurrentRolesAsync(clientId, clientRecordId, subject, audiences, ct);
        if (roles.Count == 0) return;

        var identity = (ClaimsIdentity)principal.Identity!;
        foreach (var role in roles)
            identity.AddClaim(new Claim(PandaAuthClaims.ApplicationRole, role).SetDestinations(Destinations.AccessToken));
        identity.AddClaim(new Claim(ClientRecordClaim, clientRecordId).SetDestinations(Destinations.AccessToken));

        var settings = await applications.GetSettingsAsync(client, ct);
        var lifetime = principal.GetAccessTokenLifetime() ?? MaximumLifetime;
        if (settings.TryGetValue(Settings.TokenLifetimes.AccessToken, out var raw)
            && TimeSpan.TryParse(raw, CultureInfo.InvariantCulture, out var configured) && configured < lifetime)
            lifetime = configured;
        principal.SetAccessTokenLifetime(lifetime < MaximumLifetime ? lifetime : MaximumLifetime);
    }

    internal async Task<List<string>> GetCurrentRolesAsync(string clientId, string clientRecordId, string subject,
        string[] audiences, CancellationToken ct)
    {
        // A single database statement reads application state, ownership and the current grant
        // together. The role-resource foreign key constrains every matching audience to this app.
        var roles = await (
            from binding in db.RegisteredApplicationBindings.AsNoTracking()
            join application in db.RegisteredApplications on binding.ApplicationKey equals application.Key
            join grant in db.RegisteredApplicationRoleGrants on application.Key equals grant.ApplicationKey
            join user in db.Users on grant.Subject equals user.Id
            where binding.Kind == RegisteredApplicationBinding.Client && binding.Identifier == clientId
                && binding.ClientRecordId == clientRecordId && application.Status == RegisteredApplication.EnabledStatus
                && user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed
                && grant.QualificationId == null && grant.QualificationProvider == null
                && db.RegisteredApplicationRoleResources.Count(resource => resource.ApplicationKey == application.Key
                    && resource.RoleKey == grant.RoleKey && audiences.Contains(resource.Audience)) == audiences.Length
            orderby grant.RoleKey
            select application.Key + "/" + grant.RoleKey).ToListAsync(ct);
        roles.RemoveAll(qualifications.RequiresQualification);
        return roles;
    }
}
