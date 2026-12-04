using System.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Features.PortalClients;
using PandaAuth.Server.Infrastructure.Persistence;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class PandyMobileRegistrationCommand
{
    private const string Prefix = "--register-pandy-mobile-t0000";
    private const string Argument = Prefix + "-only";
    private const string Section = "Auth:PandyMobileRegistration";
    private const string Callback = "cn.pandalabs.pandy://callback";

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument])
            return Refuse(output, "command", "command_invalid");
        if (!string.Equals(configuration[Section + ":Enabled"], "true", StringComparison.OrdinalIgnoreCase)
            || configuration["Auth:Issuer"] != NativeLoginRoute.PilotIssuer)
            return Refuse(output, Section, "pandy_mobile_registration_closed");

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (!PandyRegistrationTarget.Matches(connection, environment))
                return Refuse(output, "ConnectionStrings:Migration", "pandy_mobile_registration_provider_invalid");

            await using var provider = PortalClientCommand.Services(connection.ConnectionString);
            await using var lease = await DatabaseLease.AcquireAsync(connection.ConnectionString);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Refuse(output, "ConnectionStrings:Migration", "pandy_mobile_registration_schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            if (!await CreateOrMatchAsync(apps))
                return Refuse(output, Section, "pandy_mobile_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new
            {
                Schema = 1,
                Valid = true,
                Operation = "pandy-mobile-t0000-registration-only-v1",
                ClientId = FirstPartyClients.PandyMobile,
            });
            return 0;
        }
        catch (Exception)
        {
            // Provider errors may contain connection credentials.
            return Refuse(output, Section, "pandy_mobile_registration_failed");
        }
    }

    internal static async Task<bool> CreateOrMatchAsync(IOpenIddictApplicationManager apps)
    {
        var expected = new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.PandyMobile,
            ApplicationType = ApplicationTypes.Native,
            ClientType = ClientTypes.Public,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "Pandy App（公共客户端 / PKCE）",
            RedirectUris = { new Uri(Callback) },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        };
        expected.Permissions.UnionWith(DbSeeder.PandyClientPermissions());

        var existing = await apps.FindByClientIdAsync(FirstPartyClients.PandyMobile);
        if (existing is null)
        {
            await apps.CreateAsync(expected);
            return true;
        }

        var actual = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(actual, existing);
        return actual.ApplicationType == expected.ApplicationType && actual.ClientType == expected.ClientType
            && actual.ConsentType == expected.ConsentType && actual.ClientSecret is null && actual.JsonWebKeySet is null
            && actual.Properties.Count == 0 && actual.Settings.Count == 0
            && actual.Permissions.SetEquals(expected.Permissions) && actual.Requirements.SetEquals(expected.Requirements)
            && (await apps.GetRedirectUrisAsync(existing)).SequenceEqual([Callback])
            && (await apps.GetPostLogoutRedirectUrisAsync(existing)).IsEmpty;
    }

    private static int Refuse(TextWriter output, string key, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(key, code)]));
        return 2;
    }
}
