using System.Data;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Features.PortalClients;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Configuration;

internal static class T0000WebRegistrationCommand
{
    private const string Prefix = "--register-t0000-loopback-web";
    private const string Argument = Prefix + "-only";
    private const string HostedPrefix = "--register-t0000-tenant-web";
    private const string HostedArgument = HostedPrefix + "-only";
    internal const string RegistrationProperty = "panda.loopback-web-registration";
    internal const string HostedRegistrationProperty = "panda.tenant-web-registration";
    internal const string HostedCallbackTransitionProperty = "panda.tenant-web-callback-transition";
    private static readonly Regex HostedCallbackPattern = new(
        @"\Ahttps://t0000-[a-z](?:[a-z0-9-]{0,55}[a-z0-9])?\.pandacloud\.cc/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*\z",
        RegexOptions.NonBacktracking);
    private static readonly Regex ClientIdPattern = new(@"\A[a-z0-9][a-z0-9-]{0,63}\z", RegexOptions.NonBacktracking);
    private static readonly Regex CallbackPattern = new(@"\Ahttps://localhost:[1-9][0-9]{0,4}/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*\z",
        RegexOptions.NonBacktracking);

    internal static string? CallbackRegistrationProperty(Uri callback)
    {
        if (!callback.IsAbsoluteUri || callback.OriginalString.Length > 256 || callback.AbsoluteUri != callback.OriginalString)
            return null;
        if (CallbackPattern.IsMatch(callback.OriginalString))
            return RegistrationProperty;
        return HostedCallbackPattern.IsMatch(callback.OriginalString) ? HostedRegistrationProperty : null;
    }

    internal static bool IsRequested(string[] args) =>
        args.Any(value => value.StartsWith(Prefix, StringComparison.Ordinal) || value.StartsWith(HostedPrefix, StringComparison.Ordinal));

    internal static bool IsHostedCallbackPair(Uri first, Uri second) =>
        CallbackRegistrationProperty(first) == HostedRegistrationProperty &&
        CallbackRegistrationProperty(second) == HostedRegistrationProperty &&
        first.Host != second.Host && first.AbsolutePath == second.AbsolutePath;

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration,
        IHostEnvironment environment, TextWriter output)
    {
        if (args is not ([Argument] or [HostedArgument]))
            return Refuse(output, "command", "command_invalid");

        var hosted = args[0] == HostedArgument;
        var section = hosted ? "Auth:TenantWebRegistration" : "Auth:LoopbackWebRegistration";
        var marker = hosted ? HostedRegistrationProperty : RegistrationProperty;
        var secret = configuration[section + ":ClientSecret"];
        if (!string.Equals(configuration[section + ":Enabled"], "true", StringComparison.OrdinalIgnoreCase)
            || configuration["Auth:Issuer"] != NativeLoginRoute.PilotIssuer
            || secret is not { Length: >= 32 and <= 1024 }
            || secret.Any(character => char.IsControl(character) || char.IsWhiteSpace(character)))
            return Refuse(output, section, "registration_closed");

        var clientId = configuration[section + ":ClientId"];
        var displayName = configuration[section + ":DisplayName"];
        var callback = configuration[section + ":RedirectUri"];
        if (clientId is not { Length: >= 1 and <= 64 } || !ClientIdPattern.IsMatch(clientId)
            || FirstPartyClients.All.Contains(clientId)
            || displayName is not { Length: >= 1 and <= 128 } || string.IsNullOrWhiteSpace(displayName)
            || displayName.Any(char.IsControl)
            || !Uri.TryCreate(callback, UriKind.Absolute, out var redirectUri) || CallbackRegistrationProperty(redirectUri) != marker)
            return Refuse(output, section, "profile_invalid");

        var transition = configuration[section + ":CallbackTransition"];
        var alternate = configuration[section + ":AlternateRedirectUri"];
        Uri? alternateUri = null;
        if (transition is not null || alternate is not null)
        {
            if (!hosted || transition is not ("overlap" or "finalize") ||
                !Uri.TryCreate(alternate, UriKind.Absolute, out alternateUri) || !IsHostedCallbackPair(redirectUri, alternateUri))
                return Refuse(output, section, "profile_invalid");
        }

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Migration"));
            if (!MatchesTarget(connection, environment))
                return Refuse(output, "ConnectionStrings:Migration", "provider_invalid");

            await using var provider = PortalClientCommand.Services(connection.ConnectionString);
            await using var lease = await DatabaseLease.AcquireAsync(connection.ConnectionString);
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            if ((await db.Database.GetPendingMigrationsAsync()).Any())
                return Refuse(output, "ConnectionStrings:Migration", "schema_not_ready");

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var expected = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ApplicationType = ApplicationTypes.Web,
                ClientType = ClientTypes.Confidential,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = displayName,
                ClientSecret = secret,
                RedirectUris = { redirectUri },
                Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
                Properties = { [marker] = JsonSerializer.SerializeToElement(true) },
            };

            var existing = await applications.FindByClientIdAsync(clientId);
            var outcome = "matched";
            if (transition is not null)
            {
                if (existing is null)
                    return Refuse(output, section, "registration_conflict");
                var pair = new[] { redirectUri, alternateUri! };
                var overlap = transition == "overlap";
                if (!await MatchesAsync(applications, existing, expected, secret, overlap ? pair : [redirectUri], overlap))
                {
                    if (!await MatchesAsync(applications, existing, expected, secret, overlap ? [redirectUri] : pair, !overlap))
                        return Refuse(output, section, "registration_conflict");

                    var updated = new OpenIddictApplicationDescriptor();
                    await applications.PopulateAsync(updated, existing);
                    updated.RedirectUris.Clear();
                    updated.RedirectUris.Add(redirectUri);
                    if (overlap)
                    {
                        updated.RedirectUris.Add(alternateUri!);
                        updated.Properties.Add(HostedCallbackTransitionProperty, JsonSerializer.SerializeToElement(true));
                    }
                    else
                        updated.Properties.Remove(HostedCallbackTransitionProperty);
                    await applications.PopulateAsync(existing, updated);
                    await applications.UpdateAsync(existing);
                    if (!await MatchesAsync(applications, existing, expected, secret, overlap ? pair : [redirectUri], overlap))
                        return Refuse(output, section, "registration_conflict");
                    await scope.ServiceProvider.GetRequiredService<AdminAuditWriter>().RecordAsync(new AdminAuditLog
                    {
                        ActorUserId = "t0000-tenant-web-registration",
                        Action = "client.callbacks.update",
                        TargetType = "client",
                        TargetId = clientId,
                    });
                    outcome = "updated";
                }
            }
            else if (existing is null)
            {
                await applications.CreateAsync(expected);
                await scope.ServiceProvider.GetRequiredService<AdminAuditWriter>().RecordAsync(new AdminAuditLog
                {
                    ActorUserId = hosted ? "t0000-tenant-web-registration" : "t0000-loopback-web-registration",
                    Action = "client.register",
                    TargetType = "client",
                    TargetId = clientId,
                });
                outcome = "created";
            }
            else if (!await MatchesAsync(applications, existing, expected, secret))
                return Refuse(output, section, "registration_conflict");

            await transaction.CommitAsync();
            OperationalCommand.Write(output, new { Schema = 1, Valid = true, Outcome = outcome });
            return 0;
        }
        catch (Exception)
        {
            // The receipt must never contain provider details or credential material.
            return Refuse(output, section, "registration_failed");
        }
    }

    private static bool MatchesTarget(NpgsqlConnectionStringBuilder connection, IHostEnvironment environment)
    {
        if (!string.IsNullOrEmpty(connection.Options) || !string.IsNullOrEmpty(connection.SearchPath))
            return false;
        if (environment.IsProduction())
            return connection is { Host: "pandalabs-postgres", Port: 5432, Database: "panda_auth_t0000",
                Username: "panda_auth_t0000_migrator" };

        const string prefix = "panda_auth_quality_";
        return environment.IsDevelopment() && (connection is { Host: "127.0.0.1", Port: 43823 } ||
                ManagedPostgresFixture.IsManagedFixture(connection)) && connection.Database is { } name
            && name.StartsWith(prefix, StringComparison.Ordinal) && name.Length == prefix.Length + 32
            && name.AsSpan(prefix.Length).IndexOfAnyExcept("0123456789abcdef") < 0;
    }

    private static async Task<bool> MatchesAsync(IOpenIddictApplicationManager applications, object existing,
        OpenIddictApplicationDescriptor expected, string secret, IReadOnlyCollection<Uri>? redirects = null,
        bool overlap = false)
    {
        var actual = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(actual, existing);
        var registered = await applications.GetRedirectUrisAsync(existing);
        var expectedRedirects = redirects ?? expected.RedirectUris;
        return actual.ClientId == expected.ClientId && actual.ApplicationType == expected.ApplicationType
            && actual.ClientType == expected.ClientType && actual.ConsentType == expected.ConsentType
            && actual.DisplayName == expected.DisplayName && actual.DisplayNames.Count == 0
            && actual.JsonWebKeySet is null && actual.Properties.Count == (overlap ? 2 : 1) && actual.Settings.Count == 0
            && actual.Properties.TryGetValue(expected.Properties.Keys.Single(), out var marker) && marker.ValueKind == JsonValueKind.True
            && (!overlap || actual.Properties.TryGetValue(HostedCallbackTransitionProperty, out var transition)
                && transition.ValueKind == JsonValueKind.True)
            && actual.Permissions.SetEquals(expected.Permissions) && actual.Requirements.SetEquals(expected.Requirements)
            && registered.Length == expectedRedirects.Count
            && registered.ToHashSet(StringComparer.Ordinal).SetEquals(expectedRedirects.Select(uri => uri.AbsoluteUri))
            && (await applications.GetPostLogoutRedirectUrisAsync(existing)).IsEmpty
            && await applications.ValidateClientSecretAsync(existing, secret);
    }

    private static int Refuse(TextWriter output, string key, string code)
    {
        OperationalCommand.Write(output, new ConfigurationReport(1, false, [new(key, code)]));
        return 2;
    }
}
