using System.Text.Json;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Authorization;

/// <summary>Reports only roles still granted to the token subject and its registered resources.</summary>
internal sealed class ApplicationRoleIntrospection(
    ApplicationRoleClaims roles,
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes) : IOpenIddictServerHandler<OpenIddictServerEvents.HandleIntrospectionRequestContext>
{
    public async ValueTask HandleAsync(OpenIddictServerEvents.HandleIntrospectionRequestContext context)
    {
        // Only the existing application-claim projection is filtered. Token activity and other
        // introspection contracts remain under OpenIddict and the existing security checks.
        context.Claims.Remove(ApplicationRoleClaims.ClientRecordClaim);
        if (!context.Claims.Remove(PandaAuthClaims.ApplicationRole)) return;

        var token = context.GenericTokenPrincipal;
        var callerId = context.Request.ClientId;
        var ct = context.CancellationToken;
        if (token is null || !token.HasTokenType(TokenTypeIdentifiers.AccessToken)
            || token.GetClaims(PandaAuthClaims.SubjectType) is not [PandaAuthClaims.SubjectTypes.Human]
            || token.GetClaims(Claims.Subject) is not [var subject] || string.IsNullOrEmpty(subject)
            || !token.HasScope(Scopes.Roles) || string.IsNullOrEmpty(callerId)
            || token.GetPresenters() is not [var presenter] || string.IsNullOrEmpty(presenter)
            || token.GetClaims(ApplicationRoleClaims.ClientRecordClaim) is not [var issuedClientRecord])
            return;

        var audiences = token.GetAudiences();
        if (!audiences.Contains(callerId, StringComparer.Ordinal)) return;
        var caller = await applications.FindByClientIdAsync(callerId, ct);
        if (caller is null || !await applications.HasClientTypeAsync(caller, ClientTypes.Confidential, ct)) return;

        var client = await applications.FindByClientIdAsync(presenter, ct);
        if (client is null || await applications.GetIdAsync(client, ct) != issuedClientRecord) return;

        var registeredAudiences = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var audience in scopes.ListResourcesAsync(token.GetScopes(), ct))
            registeredAudiences.Add(audience);
        if (!registeredAudiences.SetEquals(audiences)) return;

        var current = await roles.GetCurrentRolesAsync(presenter, issuedClientRecord, subject, audiences.ToArray(), ct);
        var allowed = current.Intersect(token.GetClaims(PandaAuthClaims.ApplicationRole), StringComparer.Ordinal).ToArray();
        if (allowed.Length == 1)
            context.Claims[PandaAuthClaims.ApplicationRole] = allowed[0];
        else if (allowed.Length > 1)
            context.Claims[PandaAuthClaims.ApplicationRole] = new OpenIddictParameter(JsonSerializer.SerializeToElement(allowed));
    }
}
