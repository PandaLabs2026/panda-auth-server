using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using PandaAuth.Server.Domain;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class AccountSecurityVersion
{
    internal static string From(PandaUser user)
    {
        if (string.IsNullOrEmpty(user.Id) || string.IsNullOrEmpty(user.SecurityStamp))
            throw new InvalidOperationException("Account security stamp is required.");
        return Convert.ToHexStringLower(SHA256.HashData(
            Encoding.UTF8.GetBytes("PandaAuth.SecurityVersion.v1\0" + user.Id + "\0" + user.SecurityStamp)));
    }

    internal static bool Matches(ClaimsPrincipal? principal, PandaUser? user)
    {
        var versions = principal?.FindAll(PandaAuthClaims.SecurityVersion).ToArray() ?? [];
        return user is { Status: UserStatus.Active } && !string.IsNullOrEmpty(user.SecurityStamp)
            && versions.Length == 1 && versions[0].Value == From(user);
    }

    internal static async Task<bool> IsCurrentAsync(ClaimsPrincipal principal, UserService users, AccountAdmission? admission, CancellationToken cancellationToken)
    {
        var subjects = principal.FindAll("sub").ToArray();
        var user = subjects.Length == 1 ? await users.FindByIdAsync(subjects[0].Value) : null;
        if (user is null || !Matches(principal, user) ||
            (admission is not null && !await admission.AllowsTokenAsync(user, principal, cancellationToken))) return false;
        // Introspection must stop exposing a removed Console role even while the grant is current.
        if (principal.GetPresenters().Contains(FirstPartyClients.CloudConsoleWeb, StringComparer.Ordinal) &&
            principal.HasClaim(c => c.Type == ApplicationGrantValidation.VersionClaim))
            return !principal.FindAll("role").Select(c => c.Value)
                .Except(await users.GetRolesAsync(user), StringComparer.Ordinal).Any();
        return true;
    }
}
