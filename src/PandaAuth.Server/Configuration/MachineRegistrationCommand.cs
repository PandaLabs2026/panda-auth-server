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

/// <summary>Registers one dedicated caller, audience and introspection identity without starting the web host.</summary>
internal static class MachineRegistrationCommand
{
    internal const string Argument = "--register-machine-only";
    private const string Section = "Auth:MachineRegistration";
    private const string RegistrationProperty = "panda-auth.machine-registration.v1";
    private static readonly Regex Identifier = new(@"\A[a-z][a-z0-9-]{2,95}\z", RegexOptions.CultureInvariant);
    private static readonly Regex ReadScope = new(@"\A[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+\.read\z", RegexOptions.CultureInvariant);

    internal static bool IsRequested(string[] args) =>
        args.Any(arg => arg.StartsWith("--register-machine", StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument]) return Reject(output, "command_invalid");
        var section = configuration.GetSection(Section);
        if (!string.Equals(section["Enabled"], "true", StringComparison.OrdinalIgnoreCase))
            return Reject(output, "machine_registration_closed");
        var caller = section["CallerId"];
        var resource = section["ResourceId"];
        var scopeName = section["Scope"];
        var callerSecret = section["CallerSecret"];
        var resourceSecret = section["ResourceSecret"];
        var issuer = section["Issuer"];
        if (!ValidIdentifier(caller) || !ValidIdentifier(resource) || caller == resource
            || scopeName is not { Length: <= 128 } || !ReadScope.IsMatch(scopeName)
            || !ValidSecret(callerSecret) || !ValidSecret(resourceSecret) || callerSecret == resourceSecret
            || issuer != configuration["Auth:Issuer"]
            || !Uri.TryCreate(issuer, UriKind.Absolute, out var origin)
            || origin.Scheme != Uri.UriSchemeHttps || origin.UserInfo.Length != 0
            || origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0)
            return Reject(output, "machine_registration_input_invalid");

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
                return Reject(output, "machine_registration_database_mismatch");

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
                return Reject(output, "machine_registration_schema_not_ready");
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var tag = JsonSerializer.SerializeToElement(new[] { issuer, caller, resource, scopeName });
            var scopes = service.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            var applications = service.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            if (!await EnsureScope(scopes, scopeName, resource!, tag)
                || !await EnsureClient(applications, caller!, callerSecret!, tag,
                    [Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + scopeName])
                || !await EnsureClient(applications, resource!, resourceSecret!, tag, [Permissions.Endpoints.Introspection]))
                return Reject(output, "machine_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = "machine-registration-v1" });
            return 0;
        }
        catch (Exception)
        {
            // Provider and validation exceptions may contain connection information or input values.
            return Reject(output, "machine_registration_failed");
        }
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

    private static int Reject(TextWriter output, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(Section, code)]));
        return 2;
    }
}
