using System.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.PortalClients;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class AccountIdentityCallbackRegistrationCommand
{
    private const string Section = "Auth:AccountIdentityCallbackRegistration";
    private const string Prefix = "--account-identity-callback-";
    internal const string AddArgument = Prefix + "add";
    internal const string RemoveArgument = Prefix + "remove";
    internal const string InternetIssuer = "https://auth.pandacloud.cc/";
    internal const string LoginCallback = "https://account.pandacloud.cc/admin/identity/callback/login/pandaauth";
    private const string ExistingLogin = InternetIssuer + "admin/callback/login/pandaauth";
    private const string ExistingLogout = InternetIssuer + "admin/callback/logout/pandaauth";
    private static readonly Uri Callback = new(LoginCallback);

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not ([AddArgument] or [RemoveArgument]))
            return Reject(output, "command_invalid");
        if (configuration["Auth:Issuer"] != InternetIssuer
            || !string.Equals(configuration[Section + ":Enabled"], "true", StringComparison.OrdinalIgnoreCase))
            return Reject(output, "registration_closed");

        var report = StartupConfiguration.Validate(configuration, environment, migrate: true);
        if (!report.Valid)
        {
            OperationalCommand.Write(output, report);
            return 2;
        }

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (connection.Database != configuration[Section + ":Database"])
                return Reject(output, "database_mismatch");

            await using var provider = PortalClientCommand.Services(connection.ConnectionString);
            await using var lease = await DatabaseLease.AcquireAsync(connection.ConnectionString);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Reject(output, "schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var client = await apps.FindByClientIdAsync(PandaAuthAdminApi.ClientId);
            if (client is null || !await apps.HasClientTypeAsync(client, ClientTypes.Confidential))
                return Reject(output, "admin_client_mismatch");

            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, client);
            // The issuer enforces PKCE globally, including older seeded clients.
            if (!descriptor.RedirectUris.Any(uri => uri.OriginalString == ExistingLogin)
                || !descriptor.PostLogoutRedirectUris.Any(uri => uri.OriginalString == ExistingLogout)
                || !descriptor.Permissions.IsSupersetOf([Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code, Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + PandaAuthAdminApi.Scope]))
                return Reject(output, "admin_client_mismatch");

            var registered = descriptor.RedirectUris.FirstOrDefault(uri => uri.OriginalString == LoginCallback);
            if (registered is null && descriptor.RedirectUris.Contains(Callback))
                return Reject(output, "callback_conflict");
            var adding = args[0] == AddArgument;
            var changed = adding ? descriptor.RedirectUris.Add(Callback)
                : registered is not null && descriptor.RedirectUris.Remove(registered);
            if (changed)
            {
                // Populate and Update retain the existing stored client-secret hash.
                await apps.PopulateAsync(client, descriptor);
                await apps.UpdateAsync(client);
                await scope.ServiceProvider.GetRequiredService<AdminAuditWriter>().RecordAsync(new AdminAuditLog
                {
                    ActorUserId = "account-identity-callback-registration",
                    Action = adding ? "client.callback.add" : "client.callback.remove",
                    TargetType = "client",
                    TargetId = PandaAuthAdminApi.ClientId,
                });
            }
            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Changed = changed });
            return 0;
        }
        catch (Exception)
        {
            // The command receipt never includes the connection string or provider diagnostics.
            return Reject(output, "registration_failed");
        }
    }

    private static int Reject(TextWriter output, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(Section, code)]));
        return 2;
    }
}
