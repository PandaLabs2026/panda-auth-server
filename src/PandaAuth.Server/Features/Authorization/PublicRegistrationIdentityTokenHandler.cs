using System.Security.Claims;
using OpenIddict.Server;
using Microsoft.AspNetCore;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Authorization;

// Add the registration receipt to the identity-token projection only. Never attach it
// to the sign-in principal used to build access or refresh tokens.
internal sealed class PublicRegistrationIdentityTokenHandler
    : IOpenIddictServerHandler<OpenIddictServerEvents.ProcessSignInContext>
{
    public ValueTask HandleAsync(OpenIddictServerEvents.ProcessSignInContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        if (http?.Items[typeof(PublicRegistrationIdentityTokenHandler)] is string receipt &&
            context.IdentityTokenPrincipal?.Identity is ClaimsIdentity identity)
            identity.AddClaim(new Claim(PandaAuthPublicRegistration.ResultClaim, receipt));

        return ValueTask.CompletedTask;
    }
}
