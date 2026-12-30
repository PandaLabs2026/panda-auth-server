using Microsoft.AspNetCore.HttpOverrides;
using Npgsql;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Configuration;

public sealed record ConfigurationError(string Key, string Code);
public sealed record ConfigurationReport(int Schema, bool Valid, ConfigurationError[] Errors);

/// <summary>Side-effect-free apart from an immediately deleted, uniquely named DP permission probe.</summary>
public static class StartupConfiguration
{
    public static ConfigurationReport Validate(IConfiguration configuration, IHostEnvironment environment, bool migrate)
    {
        var errors = new List<ConfigurationError>();
        void Check(string key, string code, Action check)
        {
            try { check(); }
            catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or FormatException or
                IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { errors.Add(new(key, code)); }
        }
        AuthOptions? options = null;
        Check("Auth", "auth_binding_invalid", () => options = configuration.GetSection(AuthOptions.SectionName).Get<AuthOptions>() ?? new());
        var connectionKey = migrate ? "Migration" : "Default";
        Check("ConnectionStrings:" + connectionKey, "connection_invalid", () =>
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString(connectionKey));
            if (string.IsNullOrWhiteSpace(connection.Host) || string.IsNullOrWhiteSpace(connection.Database) || string.IsNullOrWhiteSpace(connection.Username))
                throw new InvalidOperationException();
        });
        if (options is null) return new(1, false, errors.ToArray());
        var production = environment.IsProduction();
        Check("Auth:Issuer", "issuer_invalid", () =>
        {
            if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out var issuer) || string.IsNullOrWhiteSpace(issuer.Host) ||
                issuer.UserInfo.Length > 0 || issuer.Query.Length > 0 || issuer.Fragment.Length > 0 ||
                (issuer.Scheme != Uri.UriSchemeHttps && (issuer.Scheme != Uri.UriSchemeHttp || !issuer.IsLoopback)))
                throw new InvalidOperationException();
        });
        if (production && Uri.TryCreate(options.Issuer, UriKind.Absolute, out var canonical) && canonical.Scheme != Uri.UriSchemeHttps)
            errors.Add(new("Auth:Issuer", "issuer_https_required"));
        Check("Auth:Keys", "signing_window_invalid", options.Keys.Validate);
        Check("Auth:Retention", "retention_invalid", options.Retention.Validate);
        Check("Auth:Mfa", "mfa_invalid", () => options.Mfa.Validate(production));
        Check("Auth:Seed:CloudConfig", "cloud_registration_invalid", () => CloudConfigRegistration.Validate(options));
        Check("Auth:Seed:PandamadeProduct", "pandamade_product_registration_invalid", () => PandaMadeProductRegistration.Validate(options));
        if (migrate)
        {
            if (options.Seed.Enabled) Check("Auth:Seed", "seed_permissions_invalid", () => SeedPermissionPolicy.Validate(options.Seed));
            return new(1, errors.Count == 0, errors.ToArray());
        }
        if (production) Check("Profile:HostedOperationServiceClientId", "hosted_operation_pair_invalid",
            () => MachineRegistrationCommand.ValidateProofRuntime(configuration));
        Check("Auth:ApplicationGrants", "account_cutover_invalid", () => ValidateAccountCutover(configuration));
        Check("Auth:NativeLogin", "native_login_invalid", () =>
            NativeLoginRoute.ReadSettings(configuration, environment, options.TenantRouting));
        Check("PANDA_AUTH_TRUSTED_PROXY", "proxy_invalid", () => TenantForwardedHeaders.Configure(new ForwardedHeadersOptions(), configuration));
        if (production && options.CookieSecure != CookieSecurePolicy.Always)
            errors.Add(new("Auth:CookieSecure", "secure_cookie_required"));
        if (production && string.IsNullOrWhiteSpace(options.DataProtectionKeyPath))
            errors.Add(new("Auth:DataProtectionKeyPath", "dp_required"));
        else if (!string.IsNullOrWhiteSpace(options.DataProtectionKeyPath))
            Check("Auth:DataProtectionKeyPath", "dp_not_writable", () => ProbeDirectory(options.DataProtectionKeyPath));
        Check("Auth:RateLimit", "rate_limit_invalid", () =>
        {
            if (new[] { options.RateLimit.IpPerMinute, options.RateLimit.AccountPerMinute,
                options.RateLimit.MfaChallengeIpPerMinute, options.RateLimit.MfaChallengeAccountPerMinute,
                options.Mgmt.RateLimit.ReadPerMinute, options.Mgmt.RateLimit.WritePerMinute, options.Mgmt.RateLimit.SecretPerMinute,
                options.Audit.RetentionDays }.Any(value => value <= 0)) throw new InvalidOperationException();
        });
        Check("TeamNotices", "team_notices_invalid", () => TeamNoticeDelivery.Configure(
            null, configuration, environment.EnvironmentName, options.Issuer));
        Check("Email", "email_invalid", () =>
        {
            var email = configuration.GetSection(EmailOptions.SectionName).Get<EmailOptions>() ?? new();
            if (!EmailIsValid(email, production)) throw new InvalidOperationException();
            NewEnvironmentDelivery.Validate(configuration, email, production, options.Issuer);
            PublicRegistrationRecipients.Validate(configuration, email, production, options.Issuer);
        });
        return new(1, errors.Count == 0, errors.ToArray());
    }

    private static void ValidateAccountCutover(IConfiguration config)
    {
        PublicSso.Validate(config);
        var unified = AccountAdmission.IsUnified(config);
        if (config.GetValue<bool>(LoginSessionService.AccountSsoKey) &&
            (!unified || !config.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled)))
            throw new InvalidOperationException();

        var grants = config.GetSection("Auth:ApplicationGrants");
        var enforce = grants.GetSection("Enforce");
        // IConfiguration keys ignore case. Reject unrecognized applications and nested
        // or empty switches so a misspelling cannot silently retain the old admission.
        string[] keys = [ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin,
            ApplicationGrant.CloudConsole, ApplicationGrant.PandaMadeAdmin];
        if (enforce.Value is not null || enforce.GetChildren().Any(item =>
            !keys.Contains(item.Key, StringComparer.OrdinalIgnoreCase) || item.GetChildren().Any() ||
            !bool.TryParse(item.Value, out _)))
            throw new InvalidOperationException();

        var migration = config.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly");
        var actions = config.GetValue<bool>("IdentityWorkspace:GrantActionsOnly");
        if (config.GetValue<bool>("IdentityWorkspace:SingleAdminMigration") && !migration)
            throw new InvalidOperationException();
        if (migration && (actions || !unified || !AccountEmailLogin.Required(config, "panda-account-admin-web") ||
            enforce.GetValue<bool>(ApplicationGrant.AccountAdmin) || enforce.GetValue<bool>(ApplicationGrant.IdentityAdmin)))
            throw new InvalidOperationException();
        if ((actions || grants.GetValue<bool>("AdminShell")) &&
            !ApplicationGrantValidation.IdentityEnabled(config, PandaAuthAdminApi.ClientId))
            throw new InvalidOperationException();

        CheckProduct(FirstPartyClients.CloudConsoleWeb, ApplicationGrant.CloudConsole, "ManageCloudConsole");
        CheckProduct(FirstPartyClients.PandamadeAdmin, ApplicationGrant.PandaMadeAdmin, "ManagePandaMadeAdmin");

        void CheckProduct(string client, string key, string manage)
        {
            if (enforce.GetValue<bool>(key) && !ApplicationGrantValidation.UsesIndependentAdmission(config, client))
                throw new InvalidOperationException();
            if (grants.GetValue<bool>(manage) && (!actions || !AccountEmailLogin.Required(config, client)))
                throw new InvalidOperationException();
        }
    }

    internal static bool EmailIsValid(EmailOptions options, bool production) => !production ||
        (options.Transport.Equals("Resend", StringComparison.OrdinalIgnoreCase)
            ? !string.IsNullOrWhiteSpace(options.ApiKey) && !string.IsNullOrWhiteSpace(options.FromAddress)
            : options.Transport.Equals("Notify", StringComparison.OrdinalIgnoreCase) &&
                (!string.IsNullOrWhiteSpace(options.NotifyUrl) || !string.IsNullOrWhiteSpace(options.NotifyUrls)) &&
                !string.IsNullOrWhiteSpace(options.NotifyTenantId) &&
                (!string.IsNullOrWhiteSpace(options.NotifyTokenFile) || !string.IsNullOrWhiteSpace(options.NotifyClientCertificateFile)));

    private static void ProbeDirectory(string path)
    {
        if (!Directory.Exists(path)) throw new DirectoryNotFoundException();
        var probe = Path.Combine(path, ".panda-config-probe-" + Guid.NewGuid().ToString("N"));
        using var stream = new FileStream(probe, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        stream.WriteByte(0);
        stream.Flush(flushToDisk: true);
    }
}
