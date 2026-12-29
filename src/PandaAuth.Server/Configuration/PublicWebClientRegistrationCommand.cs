using System.Data;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class PublicWebClientRegistrationCommand
{
    internal const string Argument = "--register-public-web-client-only";
    internal const string SetProductLanguageArgument = "--set-public-product-language-only";
    private const string LanguagePermission = Permissions.Prefixes.Scope + JwtRegisteredClaimNames.Locale;
    internal const string SetAccountCenterRegistrationArgument = "--set-account-center-registration-only";
    private const string Section = "Auth:PublicWebClientRegistration";
    private const string Issuer = "https://auth.pandacloud.cc/";

    internal const string DriveArgument = "--register-public-drive-client-only";
    internal const string AccountSessionClient = "panda-account-session-api";
    internal const string AccountWebClient = "panda-account-web";
    private const string AccountAdminClient = "panda-account-admin-web";
    private static readonly Uri AccountOrigin = new("https://account.pandacloud.cc/");
    private const string DriveSection = "Auth:PublicDriveClientRegistration";
    private const string DriveClient = AccountEmailLogin.DriveDesktop;
    private const string DriveScope = "drive.team.sync";
    private const string DriveResource = "panda-drive";
    private const string DriveIntrospection = "panda-drive-introspection";

    internal static bool IsRequested(string[] args) =>
        args.Any(arg => arg.StartsWith("--register-public-web-client", StringComparison.Ordinal) ||
            arg.StartsWith("--register-public-drive-client", StringComparison.Ordinal) ||
            arg.StartsWith("--set-public-product-language", StringComparison.Ordinal) ||
            arg.StartsWith("--set-account-center-registration", StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args.Any(arg => arg.StartsWith("--register-public-drive-client", StringComparison.Ordinal)))
            return await RegisterDriveAsync(args, configuration, environment, output);

        var section = configuration.GetSection(Section);
        var setEligibility = args is [SetAccountCenterRegistrationArgument];
        var setLanguage = args is [SetProductLanguageArgument];
        if ((!setEligibility && !setLanguage && args is not [Argument]) || !section.GetValue<bool>("Enabled") || configuration["Auth:Issuer"] != Issuer)
            return Reject(output, "public_client_registration_closed");

        var clientId = section["ClientId"];
        var secret = section["ClientSecret"];
        var accountCenter = section["Kind"] == "account-center";
        var accountAdmin = section["Kind"] == "account-admin";
        var invitationOnly = section["Kind"] == "invitation-only-product";
        var organization = section["Kind"] == OrganizationClient.Kind;
        var standaloneAccount = clientId == AccountWebClient;
        var centerOrigin = standaloneAccount ? AccountOrigin : new Uri(Issuer);
        var centerRoot = standaloneAccount ? "me" : "public/me";
        var configuredRegistration = section["AllowAccountCenterRegistration"];
        var hasRegistration = bool.TryParse(configuredRegistration, out var allowAccountCenterRegistration);
        if ((configuredRegistration is not null && !hasRegistration) || (setEligibility && (!accountCenter || !hasRegistration)) ||
            (allowAccountCenterRegistration && !accountCenter) || (standaloneAccount && !accountCenter) ||
            organization != (clientId == OrganizationClient.Id) ||
            (organization && (section["RedirectUri"] != OrganizationClient.Callback ||
                section["PostLogoutRedirectUri"] != OrganizationClient.Logout ||
                section["SessionStateClientSecret"] is not null || configuredRegistration is not null)) ||
            accountAdmin != string.Equals(clientId, AccountAdminClient, StringComparison.Ordinal))
            return Reject(output, "public_client_registration_input_invalid");

        var language = section["AllowAccountLanguage"];
        if (setLanguage ? language is not ("true" or "false") || !IsExactLanguageClient(section) : language is not null)
            return Reject(output, "public_product_language_input_invalid");

        var sessionSecret = section["SessionStateClientSecret"];
        if (section["Kind"] is not ("account-center" or "account-admin" or OrganizationClient.Kind or "product" or "invitation-only-product") ||
            clientId is null || !Regex.IsMatch(clientId, @"\A[a-z][a-z0-9-]{2,95}\z") || FirstPartyClients.All.Contains(clientId) ||
            clientId is PandaAuthSessionApi.PublicMeClientId or AccountSessionClient or "oasis-shared-ops-web" ||
            !ValidSecret(secret) || (accountCenter && (!ValidSecret(sessionSecret) || sessionSecret == secret)) ||
            !ExactHttps(section["RedirectUri"], out var callback) ||
            !ExactHttps(section["PostLogoutRedirectUri"], out var logout, allowRoot: invitationOnly) ||
            logout.Origin() != callback.Origin() || logout == callback ||
            (!organization && (OrganizationClient.OwnsCallback(callback) || OrganizationClient.OwnsCallback(logout))) ||
            (accountCenter && (callback.AbsoluteUri != new Uri(centerOrigin, centerRoot + "/callback/login/pandaauth").AbsoluteUri ||
                logout.AbsoluteUri != new Uri(centerOrigin, centerRoot + "/callback/logout/pandaauth").AbsoluteUri)) ||
            (accountAdmin && (callback.AbsoluteUri != new Uri(AccountOrigin, "admin/callback/pandaauth").AbsoluteUri ||
                logout.AbsoluteUri != new Uri(AccountOrigin, "admin/callback/logout/pandaauth").AbsoluteUri)))
            return Reject(output, "public_client_registration_input_invalid");

        var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
        if (!report.Valid)
        {
            OperationalCommand.Write(output, report);
            return 2;
        }

        try
        {
            var connection = configuration.GetConnectionString("Migration")!;
            if (string.IsNullOrWhiteSpace(section["Database"]) ||
                new NpgsqlConnectionStringBuilder(connection).Database != section["Database"])
                return Reject(output, "public_client_registration_database_mismatch");

            var services = new ServiceCollection();
            services.AddLogging(logging => logging.ClearProviders());
            services.AddDbContext<PandaAuthDbContext>(db => db.UseNpgsql(connection).UseOpenIddict());
            services.AddOpenIddict().AddCore(core =>
            {
                core.DisableEntityCaching();
                core.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>();
            });
            await using var provider = services.BuildServiceProvider();
            await using var lease = await DatabaseLease.AcquireAsync(connection);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Reject(output, "public_client_registration_schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var descriptor = organization ? OrganizationClient.Descriptor(secret!) : new OpenIddictApplicationDescriptor
            {
                ClientId = clientId, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                ConsentType = ConsentTypes.Implicit,
                RedirectUris = { callback }, PostLogoutRedirectUris = { logout },
                Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                    Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
                Properties = { [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement(accountAdmin ? "platform" : "public"),
                    [AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(!accountAdmin && !invitationOnly && (!accountCenter || allowAccountCenterRegistration)) },
            };
            if (accountAdmin || invitationOnly)
                descriptor.Permissions.UnionWith([Permissions.GrantTypes.RefreshToken, Permissions.Scopes.Profile]);

            if (accountCenter)
            {
                var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
                foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
                {
                    var resource = await scopes.FindByNameAsync(name);
                    if (resource is null || !(await scopes.GetResourcesAsync(resource)).SequenceEqual([ProfileScopes.Resource]))
                        return Reject(output, "public_account_center_profile_scope_mismatch");
                    descriptor.Permissions.Add(Permissions.Prefixes.Scope + name);
                }
                descriptor.Permissions.UnionWith([Permissions.Endpoints.Revocation, Permissions.GrantTypes.RefreshToken,
                    Permissions.Scopes.Profile, Permissions.Scopes.Roles]);
                var sessionScope = await scopes.FindByNameAsync(PandaAuthSessionApi.Scope);
                if (sessionScope is null || !(await scopes.GetResourcesAsync(sessionScope)).SequenceEqual([PandaAuthSessionApi.Audience]))
                    return Reject(output, "public_account_center_session_scope_mismatch");

                var sessionClient = new OpenIddictApplicationDescriptor
                {
                    ClientId = standaloneAccount ? AccountSessionClient : PandaAuthSessionApi.PublicMeClientId,
                    ClientSecret = sessionSecret,
                    ClientType = ClientTypes.Confidential, ConsentType = ConsentTypes.Implicit,
                    Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials,
                        Permissions.Prefixes.Scope + PandaAuthSessionApi.Scope },
                };
                if (!await CreateOrMatchAsync(applications, sessionClient, requireExisting: setEligibility))
                    return Reject(output, "public_account_center_session_client_conflict");
            }

            if (setLanguage && language == "true")
            {
                // UserInfo only. Never give a product a new API audience.
                var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
                var locale = await scopes.FindByNameAsync(JwtRegisteredClaimNames.Locale);
                if (locale is null)
                    await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = JwtRegisteredClaimNames.Locale });
                else if (!(await scopes.GetResourcesAsync(locale)).IsEmpty)
                    return Reject(output, "public_product_language_scope_mismatch");
                descriptor.Permissions.Add(LanguagePermission);
            }

            if (!await CreateOrMatchAsync(applications, descriptor, updateRegistration: setEligibility,
                    updateLanguage: setLanguage))
                return Reject(output, "public_client_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true,
                Operation = setLanguage ? "public-product-language-v1" :
                    setEligibility ? "account-center-registration-eligibility-v1" : "public-web-client-registration-v1" });
            return 0;
        }
        catch (Exception)
        {
            return Reject(output, "public_client_registration_failed");
        }
    }

    private static async Task<int> RegisterDriveAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        var section = configuration.GetSection(DriveSection);
        int Fail(string code) => Reject(output, code, DriveSection);
        if (args is not [DriveArgument] || !section.GetValue<bool>("Enabled") || configuration["Auth:Issuer"] != Issuer)
            return Fail("public_drive_registration_closed");

        var secret = section["IntrospectionSecret"];
        if (secret is not { Length: >= 32 and <= 256 } || secret.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            return Fail("public_drive_registration_secret_invalid");
        var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
        if (!report.Valid)
        {
            OperationalCommand.Write(output, report);
            return 2;
        }

        try
        {
            var connection = configuration.GetConnectionString("Migration")!;
            if (string.IsNullOrWhiteSpace(section["Database"]) ||
                new NpgsqlConnectionStringBuilder(connection).Database != section["Database"])
                return Fail("public_drive_registration_database_mismatch");

            var services = new ServiceCollection();
            services.AddLogging(logging => logging.ClearProviders());
            services.AddDbContext<PandaAuthDbContext>(db => db.UseNpgsql(connection).UseOpenIddict());
            services.AddOpenIddict().AddCore(core =>
            {
                core.DisableEntityCaching();
                core.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>();
            });
            await using var provider = services.BuildServiceProvider();
            await using var lease = await DatabaseLease.AcquireAsync(connection);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Fail("public_drive_registration_schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var permission = new OpenIddictScopeDescriptor { Name = DriveScope, Resources = { DriveResource, DriveIntrospection } };
            var existingScope = await scopes.FindByNameAsync(DriveScope);
            if (existingScope is null)
                await scopes.CreateAsync(permission);
            else if (!permission.Resources.SetEquals(await scopes.GetResourcesAsync(existingScope)))
                return Fail("public_drive_registration_scope_conflict");

            var desktop = new OpenIddictApplicationDescriptor
            {
                ApplicationType = ApplicationTypes.Native,
                ClientId = DriveClient, ClientType = ClientTypes.Public, ConsentType = ConsentTypes.Implicit,
                RedirectUris = { new Uri("http://127.0.0.1/drive/callback") },
                Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code, Permissions.Prefixes.Scope + DriveScope },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
                Properties = { [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public"),
                    [AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(false) },
            };
            var introspection = new OpenIddictApplicationDescriptor
            {
                ClientId = DriveIntrospection, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                ConsentType = ConsentTypes.Implicit, Permissions = { Permissions.Endpoints.Introspection },
            };
            if (!await CreateOrMatchAsync(applications, desktop) || !await CreateOrMatchAsync(applications, introspection))
                return Fail("public_drive_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = "public-drive-client-registration-v1" });
            return 0;
        }
        catch (Exception)
        {
            return Fail("public_drive_registration_failed");
        }
    }

    private static bool IsExactLanguageClient(IConfiguration section) =>
        (section["ClientId"], section["Kind"], section["RedirectUri"], section["PostLogoutRedirectUri"]) is
            (AccountEmailLogin.BambooWeb, "product",
                "https://bamboo.pandacloud.cc/callback/pandaauth", "https://bamboo.pandacloud.cc/callback/logout/pandaauth")
            or (AccountEmailLogin.OasisSharedWeb, "invitation-only-product",
                "https://oasis.pandacloud.cc/signin-oidc", "https://oasis.pandacloud.cc/");

    private static async Task<bool> CreateOrMatchAsync(IOpenIddictApplicationManager applications,
        OpenIddictApplicationDescriptor expected, bool requireExisting = false, bool updateRegistration = false,
        bool updateLanguage = false)
    {
        var existing = await applications.FindByClientIdAsync(expected.ClientId!);
        if (existing is null)
        {
            if (requireExisting || updateRegistration || updateLanguage)
                return false;
            await applications.CreateAsync(expected);
            return true;
        }

        var current = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(current, existing);
        var needsUpdate = false;
        if (updateRegistration)
        {
            if (!current.Properties.TryGetValue(AccountAdmission.RegistrationProperty, out var previous) ||
                previous.ValueKind is not (JsonValueKind.False or JsonValueKind.True))
                return false;
            var desired = expected.Properties[AccountAdmission.RegistrationProperty];
            needsUpdate = !JsonElement.DeepEquals(previous, desired);
            current.Properties[AccountAdmission.RegistrationProperty] = desired;
        }
        if (updateLanguage)
        {
            needsUpdate = expected.Permissions.Contains(LanguagePermission)
                ? current.Permissions.Add(LanguagePermission)
                : current.Permissions.Remove(LanguagePermission);
        }
        var matches = current.ApplicationType == expected.ApplicationType && current.ClientType == expected.ClientType &&
            current.ConsentType == expected.ConsentType && current.Permissions.SetEquals(expected.Permissions) &&
            current.Requirements.SetEquals(expected.Requirements) && current.RedirectUris.SetEquals(expected.RedirectUris) &&
            current.PostLogoutRedirectUris.SetEquals(expected.PostLogoutRedirectUris) && current.Settings.Count == 0 &&
            current.JsonWebKeySet is null && current.Properties.Count == expected.Properties.Count &&
            expected.Properties.All(pair => current.Properties.TryGetValue(pair.Key, out var value) && JsonElement.DeepEquals(pair.Value, value)) &&
            (expected.ClientSecret is null ? string.IsNullOrEmpty(current.ClientSecret) :
                await applications.ValidateClientSecretAsync(existing, expected.ClientSecret));
        if (matches && needsUpdate)
            await applications.UpdateAsync(existing, current);
        return matches;
    }

    private static bool ValidSecret(string? secret) => secret is { Length: >= 32 and <= 256 } &&
        !secret.Any(c => char.IsControl(c) || char.IsWhiteSpace(c));

    private static bool ExactHttps(string? value, [NotNullWhen(true)] out Uri? uri, bool allowRoot = false) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri) && uri.Scheme == Uri.UriSchemeHttps &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0 && (allowRoot || uri.AbsolutePath != "/");

    private static string Origin(this Uri uri) => uri.GetLeftPart(UriPartial.Authority);

    private static int Reject(TextWriter output, string code, string section = Section)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(section, code)]));
        return 2;
    }
}
