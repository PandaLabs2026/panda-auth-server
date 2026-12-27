using System.ComponentModel.DataAnnotations;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class AccountEmailLogin
{
    internal static bool UsesEmail(IConfiguration? configuration, AccountAudience audience) =>
        configuration?.GetValue<bool>(audience == AccountAudience.Public
            ? "Auth:EmailLogin:PublicEnabled"
            : "Auth:EmailLogin:PlatformEnabled") == true;

    internal static bool UsesEmail(IConfiguration configuration, string nativeClientId) =>
        NativeClients(configuration).Contains(nativeClientId, StringComparer.Ordinal);

    internal const string OasisSharedWeb = "oasis-shared-web";
    internal const string DriveDesktop = "panda-drive-desktop";
    internal const string BambooWeb = "bamboo-web";
    internal const string Evidence = "panda_verified_email_login";

    internal static bool Required(IConfiguration? configuration, string? clientId) => clientId switch
    {
        OrganizationClient.Id => true,
        "panda-account-web" => configuration?.GetValue<bool>("Auth:EmailLogin:AccountWebEnabled") == true,
        "panda-account-admin-web" => configuration?.GetValue<bool>("Auth:EmailLogin:AccountAdminEnabled") == true,
        FirstPartyClients.PandamadeAdmin => configuration?["Auth:Issuer"] == PandaMadeScopes.CloudIssuer &&
            configuration.GetValue<bool>("Auth:EmailLogin:PandaMadeAdminEnabled"),
        FirstPartyClients.CloudConsoleWeb => configuration?["Auth:Issuer"] == "https://auth.pandacloud.cc/" &&
            configuration.GetValue<bool>("Auth:EmailLogin:CloudConsoleWebEnabled"),
        OasisSharedWeb => configuration?.GetValue<bool>("Auth:EmailLogin:OasisSharedWebEnabled") == true,
        DriveDesktop => configuration?.GetValue<bool>("Auth:EmailLogin:DriveDesktopEnabled") == true,
        BambooWeb => configuration?.GetValue<bool>("Auth:EmailLogin:BambooWebEnabled") == true,
        _ => false
    };

    internal static bool ValidAddress(string? email, string? normalized)
    {
        var address = email?.Trim();
        return address is { Length: > 0 and <= 256 } && new EmailAddressAttribute().IsValid(address)
            && normalized == UserService.Normalize(address);
    }

    internal static bool Satisfied(IConfiguration? configuration, string? clientId,
        System.Security.Claims.ClaimsPrincipal? source, PandaUser user, bool workspace = false) =>
        (!workspace && !Required(configuration, clientId)) ||
        (user.EmailConfirmed && !user.EmailActivationPending && ValidAddress(user.Email, user.NormalizedEmail)
            && source?.FindAll(Evidence).Select(c => c.Value).SequenceEqual(["true"]) == true);

    internal static bool ProtectsEmail(IConfiguration? configuration, PandaUser user) =>
        ((UsesEmail(configuration, AccountAudience.Public) || Required(configuration, "panda-account-web") ||
          Required(configuration, BambooWeb) || Required(configuration, DriveDesktop) ||
          Required(configuration, OasisSharedWeb) ||
          ApplicationGrantValidation.UsesIndependentAdmission(configuration, FirstPartyClients.PandamadeAdmin) ||
          ApplicationGrantValidation.UsesIndependentAdmission(configuration, FirstPartyClients.CloudConsoleWeb)) &&
            AccountAdmission.Allows(user, AccountAudience.Public, configuration)) ||
        (user.Audience == AccountAudience.Platform &&
            (UsesEmail(configuration, AccountAudience.Platform) || Required(configuration, "panda-account-admin-web") ||
             Required(configuration, FirstPartyClients.PandamadeAdmin) ||
             Required(configuration, FirstPartyClients.CloudConsoleWeb) || NativeClients(configuration).Length > 0));

    // Existing database versions require a unique username even for accounts created in email mode.
    internal static string CompatibilityUserName(PandaUser user) => "account-" + user.Id;

    private static string[] NativeClients(IConfiguration? configuration) =>
        configuration?["Auth:EmailLogin:NativeClients"]?
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
}
