using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Security;

internal static class AccountEmailLogin
{
    internal static bool UsesEmail(IConfiguration? configuration, AccountAudience audience) =>
        configuration?.GetValue<bool>(audience == AccountAudience.Public
            ? "Auth:EmailLogin:PublicEnabled"
            : "Auth:EmailLogin:PlatformEnabled") == true;

    internal static bool UsesEmail(IConfiguration configuration, string nativeClientId) =>
        NativeClients(configuration).Contains(nativeClientId, StringComparer.Ordinal);

    internal static bool ProtectsEmail(IConfiguration? configuration, PandaUser user) =>
        (UsesEmail(configuration, AccountAudience.Public) &&
            AccountAdmission.Allows(user, AccountAudience.Public, configuration)) ||
        (user.Audience == AccountAudience.Platform &&
            (UsesEmail(configuration, AccountAudience.Platform) || NativeClients(configuration).Length > 0));

    // Existing database versions require a unique username even for accounts created in email mode.
    internal static string CompatibilityUserName(PandaUser user) => "account-" + user.Id;

    private static string[] NativeClients(IConfiguration? configuration) =>
        configuration?["Auth:EmailLogin:NativeClients"]?
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
}
