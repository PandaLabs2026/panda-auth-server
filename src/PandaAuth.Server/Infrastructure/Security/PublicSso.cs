using PandaAuth.Server.Configuration;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

// A subset of public web clients, never an alternate path to the platform SSO switch.
internal static class PublicSso
{
    internal const string Key = "Auth:SessionState:PublicSso";
    internal const string Scheme = "PandaAuth.PublicSso.v1";

    internal static bool Includes(IConfiguration? config, string? client) =>
        client is PublicWebClientRegistrationCommand.AccountWebClient or AccountEmailLogin.BambooWeb
            ? Enabled(config)
            : client == AccountEmailLogin.OasisSharedWeb && config?[Key] == "BambooAndSales" && Enabled(config);

    internal static bool Enabled(IConfiguration? config) =>
        config?[Key] is "Bamboo" or "BambooAndSales" &&
        config["Auth:Issuer"] == "https://auth.pandacloud.cc/" && config.GetValue("Auth:HttpsRequired", true) &&
        !config.GetValue<bool>("Auth:TenantRouting:Enabled") && !config.GetValue<bool>(LoginSessionService.AccountSsoKey) &&
        AccountAdmission.IsUnified(config) && config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) &&
        AccountEmailLogin.Required(config, PublicWebClientRegistrationCommand.AccountWebClient) &&
        AccountEmailLogin.Required(config, AccountEmailLogin.BambooWeb) &&
        (config[Key] != "BambooAndSales" || AccountEmailLogin.Required(config, AccountEmailLogin.OasisSharedWeb)) &&
        config["Auth:AccountEntry:Mode"] is null or "Off" or "Shared";

    internal static void Validate(IConfiguration config)
    {
        if (config.GetSection(Key).GetChildren().Any() || (config[Key] is not (null or "Off") && !Enabled(config)))
            throw new InvalidOperationException();
    }
}
