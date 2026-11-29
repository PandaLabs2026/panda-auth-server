using System.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class OasisAdminRegistrationCommand
{
    private const string Prefix = "--register-oasis-admin-t0000";
    private const string Argument = Prefix + "-only";
    private const string Section = "Auth:OasisAdminRegistration";
    private const string ReadScope = "oasis.admin.grants.read";
    private const string WriteScope = "oasis.admin.grants.write";
    private const string OperatorScope = "platform.application.operator";

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument])
            return Refuse(output, "command", "command_invalid");

        try
        {
            if (!string.Equals(configuration[Section + ":Enabled"], "true", StringComparison.OrdinalIgnoreCase)
                || !ValidIssuer(configuration["Auth:Issuer"], environment))
                return Refuse(output, Section, "oasis_admin_registration_closed");

            var clients = new[]
            {
                new Client(FirstPartyClients.OasisAdminManager, configuration[Section + ":ManagementClientSecret"],
                    [Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials,
                        Permissions.Prefixes.Scope + ReadScope, Permissions.Prefixes.Scope + WriteScope]),
                new Client(FirstPartyClients.OasisAdminIntrospector, configuration[Section + ":OasisIntrospectionClientSecret"],
                    [Permissions.Endpoints.Introspection]),
                new Client(FirstPartyClients.OasisAdminOperatorIntrospector, configuration[Section + ":OperatorIntrospectionClientSecret"],
                    [Permissions.Endpoints.Introspection]),
            };
            if (clients.Any(client => !ValidSecret(client.Secret))
                || clients.Select(client => client.Secret).Distinct(StringComparer.Ordinal).Count() != clients.Length)
                return Refuse(output, Section, "oasis_admin_registration_credentials_invalid");

            var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
            if (!report.Valid)
            {
                OperationalCommand.Write(output, report);
                return 2;
            }

            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (!ValidDatabase(connection, environment))
                return Refuse(output, "ConnectionStrings:Migration", "oasis_admin_registration_provider_invalid");

            var services = new ServiceCollection();
            services.AddLogging(logging => logging.ClearProviders());
            services.AddDbContext<PandaAuthDbContext>(options => options.UseNpgsql(connection.ConnectionString).UseOpenIddict());
            services.AddOpenIddict().AddCore(core =>
            {
                core.DisableEntityCaching();
                core.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>();
            });

            await using var provider = services.BuildServiceProvider();
            await using var lease = await DatabaseLease.AcquireAsync(connection.ConnectionString);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Refuse(output, "ConnectionStrings:Migration", "oasis_admin_registration_schema_not_ready");

            await ApplyAsync(scope.ServiceProvider, db, clients);
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = "oasis-admin-t0000-registration-only-v1" });
            return 0;
        }
        catch (Exception)
        {
            return Refuse(output, Section, "oasis_admin_registration_failed");
        }
    }

    private static async Task ApplyAsync(IServiceProvider services, PandaAuthDbContext db, Client[] clients)
    {
        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);

        var web = await applications.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb)
            ?? throw new InvalidOperationException("OASIS_ADMIN_EXISTING_CONSOLE_REQUIRED");
        var permissions = (await applications.GetPermissionsAsync(web)).ToHashSet(StringComparer.Ordinal);
        var webRequirements = new[] { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode, Permissions.GrantTypes.RefreshToken, Permissions.ResponseTypes.Code };
        if (!await applications.HasClientTypeAsync(web, ClientTypes.Confidential)
            || !await applications.HasRequirementAsync(web, Requirements.Features.ProofKeyForCodeExchange)
            || !webRequirements.All(permissions.Contains)
            || permissions.Overlaps([Permissions.GrantTypes.ClientCredentials, Permissions.Endpoints.Introspection,
                Permissions.Prefixes.Scope + ReadScope, Permissions.Prefixes.Scope + WriteScope]))
            throw new InvalidOperationException("OASIS_ADMIN_CONSOLE_DRIFT");

        await EnsureScopeAsync(scopes, ReadScope, FirstPartyClients.OasisAdminIntrospector);
        await EnsureScopeAsync(scopes, WriteScope, FirstPartyClients.OasisAdminIntrospector);
        await EnsureScopeAsync(scopes, OperatorScope, FirstPartyClients.OasisAdminOperatorIntrospector);

        foreach (var client in clients)
            await EnsureClientAsync(applications, client);

        if (!permissions.Contains(Permissions.Prefixes.Scope + OperatorScope))
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, web);
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + OperatorScope);
            await applications.PopulateAsync(web, descriptor);
            await applications.UpdateAsync(web);
        }

        await transaction.CommitAsync();
    }

    private static async Task EnsureScopeAsync(IOpenIddictScopeManager scopes, string name, string audience)
    {
        var scope = await scopes.FindByNameAsync(name);
        if (scope is null)
        {
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { audience } });
            return;
        }
        if (!(await scopes.GetResourcesAsync(scope)).SequenceEqual([audience]))
            throw new InvalidOperationException("OASIS_ADMIN_SCOPE_RESOURCE_DRIFT");
    }

    private static async Task EnsureClientAsync(IOpenIddictApplicationManager apps, Client client)
    {
        var existing = await apps.FindByClientIdAsync(client.Id);
        if (existing is null)
        {
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = client.Id, ClientType = ClientTypes.Confidential, ClientSecret = client.Secret,
            };
            descriptor.Permissions.UnionWith(client.Permissions);
            await apps.CreateAsync(descriptor);
            return;
        }

        if (!await apps.HasClientTypeAsync(existing, ClientTypes.Confidential)
            || !(await apps.GetPermissionsAsync(existing)).ToHashSet(StringComparer.Ordinal).SetEquals(client.Permissions)
            || !(await apps.GetRedirectUrisAsync(existing)).IsEmpty
            || !(await apps.GetPostLogoutRedirectUrisAsync(existing)).IsEmpty
            || !(await apps.GetRequirementsAsync(existing)).IsEmpty
            || !await apps.ValidateClientSecretAsync(existing, client.Secret!))
            throw new InvalidOperationException("OASIS_ADMIN_CLIENT_DRIFT");
    }

    private static bool ValidIssuer(string? value, IHostEnvironment environment) =>
        value == PandaMadeScopes.CloudIssuer || environment.IsDevelopment()
        && Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.IsLoopback
        && uri.AbsolutePath == "/" && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    private static bool ValidDatabase(NpgsqlConnectionStringBuilder connection, IHostEnvironment environment)
    {
        if (connection.Host is not ("127.0.0.1" or "localhost") || !string.IsNullOrEmpty(connection.Options)
            || !string.IsNullOrEmpty(connection.SearchPath))
            return false;

        return environment.IsDevelopment()
            ? connection.Database is { } database && database.StartsWith("panda_auth_quality_", StringComparison.Ordinal)
            : environment.IsProduction() && connection.Port == 5432 && connection.Database == "panda_auth_fleet"
                && connection.Username == "panda_auth_fleet_migrator";
    }

    private static bool ValidSecret(string? value) =>
        value is { Length: >= 32 and <= 1024 } && !value.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch));

    private static int Refuse(TextWriter output, string key, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(key, code)]));
        return 2;
    }

    private sealed record Client(string Id, string? Secret, string[] Permissions);
}
