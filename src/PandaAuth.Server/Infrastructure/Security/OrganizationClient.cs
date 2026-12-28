using System.Security.Claims;
using System.Text.Json;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class OrganizationClient
{
    internal const string Id = "panda-account-organization-web";
    internal const string Kind = "account-organization";
    internal const string Callback = "https://account.pandacloud.cc/org/callback/pandaauth";
    internal const string Logout = "https://account.pandacloud.cc/org/callback/logout/pandaauth";

    internal static bool OwnsCallback(Uri uri)
    {
        if (!string.Equals(uri.GetLeftPart(UriPartial.Authority), "https://account.pandacloud.cc",
                StringComparison.OrdinalIgnoreCase)) return false;
        var route = Uri.UnescapeDataString(uri.AbsolutePath).TrimEnd('/');
        return string.Equals(route, "/org/callback/pandaauth", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(route, "/org/callback/logout/pandaauth", StringComparison.OrdinalIgnoreCase);
    }

    internal static OpenIddictApplicationDescriptor Descriptor(string secret) => new()
    {
        ClientId = Id, ClientType = ClientTypes.Confidential, ClientSecret = secret,
        ConsentType = ConsentTypes.Implicit,
        RedirectUris = { new Uri(Callback) }, PostLogoutRedirectUris = { new Uri(Logout) },
        Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode,
            Permissions.ResponseTypes.Code, Permissions.Scopes.Profile },
        Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        Properties = { [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public"),
            [AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(false) },
    };

    internal static bool Allows(OpenIddictRequest request, AccountAudience? audience, bool shared, bool tenant) =>
        request.ClientId == Id && audience == AccountAudience.Public && shared && !tenant &&
        request.ResponseType == ResponseTypes.Code && request.RedirectUri == Callback &&
        !string.IsNullOrWhiteSpace(request.Nonce) && !string.IsNullOrWhiteSpace(request.State) &&
        request.CodeChallengeMethod == CodeChallengeMethods.Sha256 && !string.IsNullOrWhiteSpace(request.CodeChallenge) &&
        ExactScopes(request.GetScopes());

    internal static bool HasPublicIdentity(ClaimsPrincipal principal) =>
        principal.FindAll(AccountAdmission.PublicLoginContextClaim).ToArray() is [{ Value: "true" }] &&
        !principal.HasClaim(c => c.Type is AccountAdmission.PlatformAccessVersionClaim or
            PandaAuthClaims.TenantId or PandaAuthClaims.TenantHost) &&
        ExactScopes(principal.GetScopes());

    internal static bool ExactScopes(IEnumerable<string> scopes) =>
        new HashSet<string>(scopes, StringComparer.Ordinal).SetEquals([Scopes.OpenId, Scopes.Profile]);
}
