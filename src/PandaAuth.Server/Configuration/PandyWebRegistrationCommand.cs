using System.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Infrastructure.Persistence;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class PandyWebRegistrationCommand
{
    private const string Prefix = "--register-pandy-web-t0000";
    private const string Argument = Prefix + "-only";
    private const string Section = "Auth:PandyWebRegistration";
    private const string CallbackBase = "https://t0000-pandy.pandacloud.cc/app/callback/";

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal));

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not [Argument])
            return Refuse(output, "command", "command_invalid");

        var secret = configuration[Section + ":ClientSecret"];
        if (!string.Equals(configuration[Section + ":Enabled"], "true", StringComparison.OrdinalIgnoreCase)
            || configuration["Auth:Issuer"] != NativeLoginRoute.PilotIssuer
            || secret is not { Length: >= 32 and <= 1024 }
            || secret.Any(character => char.IsWhiteSpace(character) || char.IsControl(character)))
            return Refuse(output, Section, "pandy_web_registration_closed");

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (!MatchesTarget(connection, environment))
                return Refuse(output, "ConnectionStrings:Migration", "pandy_web_registration_provider_invalid");

            await using var provider = Features.PortalClients.PortalClientCommand.Services(connection.ConnectionString);
            await using var lease = await DatabaseLease.AcquireAsync(connection.ConnectionString);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Refuse(output, "ConnectionStrings:Migration", "pandy_web_registration_schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            if (!await CreateOrMatchAsync(applications, secret))
                return Refuse(output, Section, "pandy_web_registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new
            {
                Schema = 1,
                Valid = true,
                Operation = "pandy-web-t0000-registration-only-v1",
                ClientId = FirstPartyClients.PandyWeb,
            });
            return 0;
        }
        catch (Exception)
        {
            // Keep database and client credentials out of the public receipt.
            return Refuse(output, Section, "pandy_web_registration_failed");
        }
    }

    private static bool MatchesTarget(NpgsqlConnectionStringBuilder connection, IHostEnvironment environment)
    {
        if (!string.IsNullOrEmpty(connection.Options) || !string.IsNullOrEmpty(connection.SearchPath))
            return false;

        return environment.IsDevelopment()
            ? connection is { Host: "127.0.0.1", Port: 43823, Database: { } database }
                && database.StartsWith("panda_auth_quality_", StringComparison.Ordinal)
            : environment.IsProduction() && connection is
                { Host: "pandalabs-postgres", Port: 5432, Database: "panda_auth_t0000", Username: "panda_auth_t0000_migrator" };
    }

    private static async Task<bool> CreateOrMatchAsync(IOpenIddictApplicationManager applications, string secret)
    {
        var expected = new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.PandyWeb,
            ClientType = ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "Pandy 工作台",
            ClientSecret = secret,
            RedirectUris = { new Uri(CallbackBase + "login/pandaauth") },
            PostLogoutRedirectUris = { new Uri(CallbackBase + "logout/pandaauth") },
        };
        expected.Permissions.UnionWith(DbSeeder.PandyClientPermissions());

        var existing = await applications.FindByClientIdAsync(FirstPartyClients.PandyWeb);
        if (existing is null)
        {
            await applications.CreateAsync(expected);
            return true;
        }

        var actual = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(actual, existing);
        return actual.ApplicationType == expected.ApplicationType && actual.ClientType == expected.ClientType
            && actual.ConsentType == expected.ConsentType && actual.JsonWebKeySet is null
            && actual.Properties.Count == 0 && actual.Settings.Count == 0
            && actual.Permissions.SetEquals(expected.Permissions) && actual.Requirements.SetEquals(expected.Requirements)
            && (await applications.GetRedirectUrisAsync(existing)).SequenceEqual(expected.RedirectUris.Select(uri => uri.AbsoluteUri))
            && (await applications.GetPostLogoutRedirectUrisAsync(existing)).SequenceEqual(expected.PostLogoutRedirectUris.Select(uri => uri.AbsoluteUri))
            && await applications.ValidateClientSecretAsync(existing, secret);
    }

    private static int Refuse(TextWriter output, string key, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(key, code)]));
        return 2;
    }
}
