using System.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class OasisAdminRegistrationCommand
{
    private const string Prefix = "--register-oasis-admin-t0000";
    private const string Argument = Prefix + "-only";
    private const string RepairPrefix = "--repair-cloud-console-web-pkce";
    private const string RepairArgument = RepairPrefix + "-only";
    private const string RolePrefix = "--register-oasis-admin-operator-role";
    private const string RoleArgument = RolePrefix + "-only";
    private const string RoleName = "oasis-admin-operator";
    private const string RoleId = "74f584e1-d9a3-4098-bbf0-482a8651fd38";
    private const string Section = "Auth:OasisAdminRegistration";
    private const string ReadScope = "oasis.admin.grants.read";
    private const string WriteScope = "oasis.admin.grants.write";
    private const string OperatorScope = "platform.application.operator";

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal)
            || value.StartsWith(RepairPrefix, StringComparison.Ordinal)
            || value.StartsWith(RolePrefix, StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument or RepairArgument or RoleArgument])
            return Refuse(output, "command", "command_invalid");

        var repair = args is [RepairArgument];
        var roleOnly = args is [RoleArgument];
        var enabledKey = Section + (args[0] switch
        {
            RepairArgument => ":ConsolePkceRepairEnabled",
            RoleArgument => ":OperatorRoleRegistrationEnabled",
            _ => ":Enabled",
        });
        try
        {
            if (!string.Equals(configuration[enabledKey], "true", StringComparison.OrdinalIgnoreCase)
                || !ValidIssuer(configuration["Auth:Issuer"], environment))
                return Refuse(output, repair ? enabledKey : Section,
                    repair ? "console_pkce_repair_closed" : "oasis_admin_registration_closed");

            Client[] clients = repair || roleOnly ? [] :
            [
                new Client(FirstPartyClients.OasisAdminManager, configuration[Section + ":ManagementClientSecret"],
                    [Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials,
                        Permissions.Prefixes.Scope + ReadScope, Permissions.Prefixes.Scope + WriteScope]),
                new Client(FirstPartyClients.OasisAdminIntrospector, configuration[Section + ":OasisIntrospectionClientSecret"],
                    [Permissions.Endpoints.Introspection]),
                new Client(FirstPartyClients.OasisAdminOperatorIntrospector, configuration[Section + ":OperatorIntrospectionClientSecret"],
                    [Permissions.Endpoints.Introspection]),
            ];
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

            if (roleOnly)
            {
                var changed = await EnsureOperatorRoleAsync(db);
                OperationalCommand.Write(output, new { Schema = 1, Valid = true,
                    Operation = "oasis-admin-operator-role-only-v1", Changed = changed });
            }
            else if (repair)
            {
                var changed = await RepairConsolePkceAsync(scope.ServiceProvider, db);
                OperationalCommand.Write(output, new { Schema = 1, Valid = true,
                    Operation = "cloud-console-web-pkce-repair-only-v1", Changed = changed });
            }
            else
            {
                await ApplyAsync(scope.ServiceProvider, db, clients);
                OperationalCommand.Write(output, new { Schema = 1, Valid = true, Operation = "oasis-admin-t0000-registration-only-v1" });
            }
            return 0;
        }
        catch (Exception)
        {
            return Refuse(output, Section, repair ? "console_pkce_repair_failed" : "oasis_admin_registration_failed");
        }
    }

    private static async Task<bool> EnsureOperatorRoleAsync(PandaAuthDbContext db)
    {
        // The fixed ID distinguishes a retry from an unrelated role with the same name.
        var normalized = UserService.Normalize(RoleName);
        var role = await db.Roles.SingleOrDefaultAsync(row =>
            row.Id == RoleId || row.NormalizedName == normalized || row.Name == RoleName);
        if (role is not null)
        {
            if (role.Id != RoleId || role.Name != RoleName || role.NormalizedName != normalized)
                throw new InvalidOperationException("OASIS_OPERATOR_ROLE_CONFLICT");
            return false;
        }

        var result = await new RoleService(db).CreateAsync(new PandaRole { Id = RoleId, Name = RoleName });
        if (!result.Succeeded)
            throw new InvalidOperationException("OASIS_OPERATOR_ROLE_CREATION_FAILED");
        return true;
    }

    private static async Task ApplyAsync(IServiceProvider services, PandaAuthDbContext db, Client[] clients)
    {
        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);

        var (web, permissions) = await RequireConsoleWebAsync(applications);
        if (!await applications.HasRequirementAsync(web, Requirements.Features.ProofKeyForCodeExchange))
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

    private static async Task<bool> RepairConsolePkceAsync(IServiceProvider services, PandaAuthDbContext db)
    {
        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);

        var (web, _) = await RequireConsoleWebAsync(applications);
        var requirements = await applications.GetRequirementsAsync(web);
        var changed = !requirements.Contains(Requirements.Features.ProofKeyForCodeExchange, StringComparer.Ordinal);
        if (changed)
        {
            var store = services.GetRequiredService<IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication>>();
            await store.SetRequirementsAsync((OpenIddictEntityFrameworkCoreApplication)web,
                requirements.Add(Requirements.Features.ProofKeyForCodeExchange), CancellationToken.None);
            await applications.UpdateAsync(web);
        }

        await transaction.CommitAsync();
        return changed;
    }

    private static async Task<(object Web, HashSet<string> Permissions)> RequireConsoleWebAsync(
        IOpenIddictApplicationManager applications)
    {
        var web = await applications.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb)
            ?? throw new InvalidOperationException("OASIS_ADMIN_EXISTING_CONSOLE_REQUIRED");
        var permissions = (await applications.GetPermissionsAsync(web)).ToHashSet(StringComparer.Ordinal);
        var required = new[] { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode, Permissions.GrantTypes.RefreshToken, Permissions.ResponseTypes.Code };
        if (!await applications.HasClientTypeAsync(web, ClientTypes.Confidential)
            || !required.All(permissions.Contains)
            || permissions.Overlaps([Permissions.GrantTypes.ClientCredentials, Permissions.Endpoints.Introspection,
                Permissions.Prefixes.Scope + ReadScope, Permissions.Prefixes.Scope + WriteScope]))
            throw new InvalidOperationException("OASIS_ADMIN_CONSOLE_DRIFT");

        return (web, permissions);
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
        if (connection.Host is not ("127.0.0.1" or "localhost") &&
            !(environment.IsDevelopment() && ManagedPostgresFixture.IsManagedFixture(connection)))
            return false;
        if (!string.IsNullOrEmpty(connection.Options)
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
