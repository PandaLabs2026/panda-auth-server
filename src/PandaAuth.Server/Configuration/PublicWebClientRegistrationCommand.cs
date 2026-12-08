using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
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
    private const string Section = "Auth:PublicWebClientRegistration";
    private const string Issuer = "https://auth.pandacloud.cc/";

    internal static bool IsRequested(string[] args) =>
        args.Any(arg => arg.StartsWith("--register-public-web-client", StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        var section = configuration.GetSection(Section);
        if (args is not [Argument] || !section.GetValue<bool>("Enabled") || configuration["Auth:Issuer"] != Issuer)
            return Reject(output, "public_client_registration_closed");

        var clientId = section["ClientId"];
        var secret = section["ClientSecret"];
        var accountCenter = section["Kind"] == "account-center";
        if (section["Kind"] is not ("account-center" or "product") ||
            clientId is null || !Regex.IsMatch(clientId, @"\A[a-z][a-z0-9-]{2,95}\z") || FirstPartyClients.All.Contains(clientId) ||
            secret is not { Length: >= 32 and <= 256 } || secret.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            !ExactHttps(section["RedirectUri"], out var callback) || !ExactHttps(section["PostLogoutRedirectUri"], out var logout) ||
            logout.Origin() != callback.Origin() || logout == callback ||
            (accountCenter && (callback.AbsolutePath != "/public/me/callback/login/pandaauth" ||
                logout.AbsolutePath != "/public/me/callback/logout/pandaauth" || callback.Origin() != new Uri(Issuer).Origin())))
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

            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                ConsentType = ConsentTypes.Implicit,
                RedirectUris = { callback }, PostLogoutRedirectUris = { logout },
                Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                    Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
                Properties = { [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public"),
                    [AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(!accountCenter) },
            };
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
            }

            var existing = await applications.FindByClientIdAsync(clientId);
            if (existing is null)
                await applications.CreateAsync(descriptor);
            else
            {
                var current = new OpenIddictApplicationDescriptor();
                await applications.PopulateAsync(current, existing);
                if (current.ClientType != descriptor.ClientType || current.ConsentType != descriptor.ConsentType ||
                    !current.Permissions.SetEquals(descriptor.Permissions) || !current.Requirements.SetEquals(descriptor.Requirements) ||
                    !current.RedirectUris.SetEquals(descriptor.RedirectUris) || !current.PostLogoutRedirectUris.SetEquals(descriptor.PostLogoutRedirectUris) ||
                    current.Settings.Count != 0 || current.JsonWebKeySet is not null || current.Properties.Count != descriptor.Properties.Count ||
                    !descriptor.Properties.All(pair => current.Properties.TryGetValue(pair.Key, out var value) && JsonElement.DeepEquals(pair.Value, value)) ||
                    !await applications.ValidateClientSecretAsync(existing, secret))
                    return Reject(output, "public_client_registration_conflict");
            }

            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = "public-web-client-registration-v1" });
            return 0;
        }
        catch (Exception)
        {
            return Reject(output, "public_client_registration_failed");
        }
    }

    private static bool ExactHttps(string? value, [NotNullWhen(true)] out Uri? uri) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri) && uri.Scheme == Uri.UriSchemeHttps &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0 && uri.AbsolutePath != "/";

    private static string Origin(this Uri uri) => uri.GetLeftPart(UriPartial.Authority);

    private static int Reject(TextWriter output, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(Section, code)]));
        return 2;
    }
}
