using System.Data;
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

/// <summary>Registers dedicated machine identities without starting the web host.</summary>
internal static class MachineRegistrationCommand
{
    internal const string Argument = "--register-machine-only";
    private const string ProofArgument = "--register-hosted-operation-service-only";
    private const string ProofSection = "Auth:HostedOperationRegistration";
    private const string Section = "Auth:MachineRegistration";
    private const string RegistrationProperty = "panda-auth.machine-registration.v1";
    private static readonly Regex Identifier = new(@"\A[a-z][a-z0-9-]{2,95}\z", RegexOptions.CultureInvariant);
    private static readonly Regex ReadScope = new(@"\A[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+\.read\z", RegexOptions.CultureInvariant);

    internal static bool IsRequested(string[] args) =>
        args.Any(arg => arg.StartsWith("--register-machine", StringComparison.Ordinal) ||
            arg.StartsWith("--register-hosted-operation", StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        var proof = args is [ProofArgument];
        if (!proof && args is not [Argument]) return Reject(output, "command_invalid");
        var section = configuration.GetSection(proof ? ProofSection : Section);
        int Error(string code) => Reject(output, code, section.Path);
        if (!string.Equals(section["Enabled"], "true", StringComparison.OrdinalIgnoreCase))
            return Error("machine_registration_closed");
        var caller = section["CallerId"];
        var resource = section["ResourceId"];
        var scopeName = section["Scope"];
        var callerSecret = section["CallerSecret"];
        var resourceSecret = section["ResourceSecret"];
        var issuer = section["Issuer"];
        if (proof)
        {
            if (!environment.IsProduction() || !ValidProofPair(configuration) || issuer != ApplicationGrantAuditCommand.Issuer ||
                caller != configuration["Profile:HostedOperationServiceClientId"] ||
                configuration["Profile:HostedOperationServiceProofEnabled"] is { } enabled &&
                    !string.Equals(enabled, "false", StringComparison.OrdinalIgnoreCase) ||
                section.GetChildren().Any(key => key.GetChildren().Any() || key.Value != null &&
                    key.Key is not ("Enabled" or "Issuer" or "Database" or "CallerId" or "CallerSecretFile")))
                return Error("proof_registration_input_invalid");
            try
            {
                var file = PrivateInputFile.Require(section["CallerSecretFile"], 4096);
                callerSecret = File.ReadAllText(file).TrimEnd('\r', '\n');
                if (!ValidSecret(callerSecret) || configuration.AsEnumerable().Any(item => item.Value == callerSecret))
                    return Error("proof_registration_secret_invalid");
            }
            catch (Exception)
            {
                return Error("proof_registration_secret_invalid");
            }
            resource = HostedOperationProofApi.ServiceAudience;
            scopeName = HostedOperationProofApi.ServiceScope;
        }
        else if (!ValidIdentifier(caller) || !ValidIdentifier(resource) || caller == resource
            || scopeName is not { Length: <= 128 } || !ReadScope.IsMatch(scopeName)
            || !ValidSecret(callerSecret) || !ValidSecret(resourceSecret) || callerSecret == resourceSecret
            || issuer != configuration["Auth:Issuer"]
            || !Uri.TryCreate(issuer, UriKind.Absolute, out var origin)
            || origin.Scheme != Uri.UriSchemeHttps || origin.UserInfo.Length != 0
            || origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0)
            return Error("machine_registration_input_invalid");

        var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
        if (!report.Valid)
        {
            OperationalCommand.Write(output, report);
            return 2;
        }

        try
        {
            var connection = configuration.GetConnectionString("Migration")!;
            var database = new NpgsqlConnectionStringBuilder(connection);
            if (string.IsNullOrEmpty(database.Database) || database.Database != section["Database"])
                return Error("machine_registration_database_mismatch");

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
            await using var service = provider.CreateAsyncScope();
            var db = service.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Error("machine_registration_schema_not_ready");
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var tag = JsonSerializer.SerializeToElement(new[] { issuer, caller, resource, scopeName });
            var scopes = service.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            var applications = service.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            if (proof && !await ExclusiveProofPairAsync(scopes, applications, caller!))
                return Error("proof_registration_conflict");
            if (!await EnsureScope(scopes, scopeName, resource!, tag)
                || !await EnsureClient(applications, caller!, callerSecret!, tag,
                    [Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + scopeName])
                || !proof && !await EnsureClient(applications, resource!, resourceSecret!, tag, [Permissions.Endpoints.Introspection]))
                return Error("machine_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true,
                Operation = proof ? "hosted-operation-service-registration-v1" : "machine-registration-v1" });
            return 0;
        }
        catch (Exception)
        {
            // Provider and validation exceptions may contain connection information or input values.
            return Error("machine_registration_failed");
        }
    }

    private static bool ValidProofPair(IConfiguration configuration)
    {
        var caller = configuration["Profile:HostedOperationServiceClientId"];
        return configuration["Auth:Issuer"] == ApplicationGrantAuditCommand.Issuer &&
            configuration["Profile:HostedSecurityClientId"] == PublicWebClientRegistrationCommand.AccountWebClient &&
            ValidIdentifier(caller) && caller != PublicWebClientRegistrationCommand.AccountWebClient &&
            caller != HostedOperationProofApi.ServiceAudience;
    }

    internal static void ValidateProofRuntime(IConfiguration configuration)
    {
        if (configuration.GetValue<bool>(ProofSection + ":Enabled") ||
            configuration.GetValue<bool>("Profile:HostedOperationServiceProofEnabled") &&
            (!ValidProofPair(configuration) ||
             !configuration.GetValue<bool>(Features.Profile.HostedOperationProof.EnabledKey)))
            throw new InvalidOperationException("Invalid hosted operation service pairing.");
    }

    private static async Task<bool> ExclusiveProofPairAsync(IOpenIddictScopeManager scopes,
        IOpenIddictApplicationManager applications, string caller)
    {
        // Never fill in half a registration or adopt another consumer of this single-caller scope.
        var scope = await scopes.FindByNameAsync(HostedOperationProofApi.ServiceScope);
        var client = await applications.FindByClientIdAsync(caller);
        if ((scope is null) != (client is null)) return false;
        await foreach (var application in applications.ListAsync())
            if (await applications.GetClientIdAsync(application) != caller &&
                await applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + HostedOperationProofApi.ServiceScope))
                return false;
        return true;
    }

    private static async Task<bool> EnsureScope(IOpenIddictScopeManager scopes, string name, string audience, JsonElement tag)
    {
        await foreach (var scope in scopes.ListAsync())
        {
            if (await scopes.GetNameAsync(scope) != name && (await scopes.GetResourcesAsync(scope)).Contains(audience))
                return false;
        }
        var existing = await scopes.FindByNameAsync(name);
        if (existing is not null)
            return HasTag(await scopes.GetPropertiesAsync(existing), tag)
                && (await scopes.GetResourcesAsync(existing)).SequenceEqual([audience]);
        var descriptor = new OpenIddictScopeDescriptor { Name = name, Resources = { audience } };
        descriptor.Properties.Add(RegistrationProperty, tag);
        await scopes.CreateAsync(descriptor);
        return true;
    }

    private static async Task<bool> EnsureClient(IOpenIddictApplicationManager applications, string id,
        string secret, JsonElement tag, string[] permissions)
    {
        var existing = await applications.FindByClientIdAsync(id);
        if (existing is not null)
            return HasTag(await applications.GetPropertiesAsync(existing), tag)
                && await applications.HasClientTypeAsync(existing, ClientTypes.Confidential)
                && (await applications.GetPermissionsAsync(existing)).ToHashSet(StringComparer.Ordinal).SetEquals(permissions)
                && (await applications.GetRedirectUrisAsync(existing)).IsEmpty
                && (await applications.GetPostLogoutRedirectUrisAsync(existing)).IsEmpty
                && await applications.GetConsentTypeAsync(existing) == ConsentTypes.Implicit
                && (await applications.GetRequirementsAsync(existing)).IsEmpty
                && (await applications.GetSettingsAsync(existing)).IsEmpty
                && await applications.ValidateClientSecretAsync(existing, secret);
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = id, ClientSecret = secret, ClientType = ClientTypes.Confidential, ConsentType = ConsentTypes.Implicit,
        };
        descriptor.Permissions.UnionWith(permissions);
        descriptor.Properties.Add(RegistrationProperty, tag);
        await applications.CreateAsync(descriptor);
        return true;
    }

    private static bool HasTag(IReadOnlyDictionary<string, JsonElement> properties, JsonElement expected) =>
        properties.TryGetValue(RegistrationProperty, out var tag) && JsonElement.DeepEquals(tag, expected);

    private static bool ValidIdentifier(string? id) => id is not null && Identifier.IsMatch(id)
        && !FirstPartyClients.All.Contains(id);
    private static bool ValidSecret(string? secret) => secret is { Length: >= 32 and <= 256 }
        && !secret.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));

    private static int Reject(TextWriter output, string code, string section = Section)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(section, code)]));
        return 2;
    }
}
