using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.WebUtilities;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Account;

public sealed class PublicRegistrationPolicy
{
    internal const string PilotEnabledKey = "Auth:PublicRegistrationPilot";
    internal const string PilotClientKey = "Auth:PublicRegistrationPilotClientId";
    internal const string CanarySection = "Auth:PublicRegistrationCanary";
    internal const string CanaryClientId = "knowledge-personal-canary";

    private readonly HashSet<string> allowedEmails = new(StringComparer.Ordinal);
    private string? clientId;

    internal bool Enabled { get; private init; }
    internal bool IsCanary { get; private init; }
    private bool RequireCohortForSignIn { get; init; }
    internal int IpPerMinute { get; private init; }
    internal int AccountPerMinute { get; private init; }

    internal static PublicRegistrationPolicy Load(IConfiguration configuration, IHostEnvironment environment)
    {
        var pilotEnabled = configuration.GetValue<bool>(PilotEnabledKey);
        var pilotClient = configuration[PilotClientKey];
        var canary = configuration.GetSection(CanarySection);
        var enabled = canary.GetValue<bool>("Enabled");
        var requireCohort = canary.GetValue<bool>("RequireCohortForSignIn");
        var client = canary["ClientId"];
        var expectedIssuer = canary["Issuer"];
        var issuer = configuration["Auth:Issuer"];

        if (enabled || requireCohort || client is not null || expectedIssuer is not null)
        {
            if (pilotEnabled || pilotClient is not null || !environment.IsProduction() ||
                client != CanaryClientId || !string.Equals(expectedIssuer, issuer, StringComparison.Ordinal) ||
                !Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0)
                throw new InvalidOperationException("Public registration canary requires Production, an explicit HTTPS issuer and the Knowledge canary client.");

            var policy = new PublicRegistrationPolicy
            {
                clientId = client, Enabled = enabled, IsCanary = true, RequireCohortForSignIn = requireCohort,
                IpPerMinute = canary.GetValue("IpPerMinute", 20),
                AccountPerMinute = canary.GetValue("AccountPerMinute", 5),
            };
            if (policy.IpPerMinute is < 1 or > 120 || policy.AccountPerMinute is < 1 or > 20)
                throw new InvalidOperationException("Public registration canary rate limits are out of range.");
            if (enabled)
            {
                var notifyEndpoints = configuration["Email:NotifyUrls"];
                if (string.IsNullOrWhiteSpace(notifyEndpoints))
                    notifyEndpoints = configuration["Email:NotifyUrl"];
                var endpoints = notifyEndpoints?.Split(',', StringSplitOptions.TrimEntries |
                    StringSplitOptions.RemoveEmptyEntries) ?? [];
                if (!string.Equals(configuration["Email:Transport"], "Notify", StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(configuration["Email:NotifyClientCertificateFile"]) ||
                    endpoints.Length == 0 || !endpoints.All(IsHttpsEndpoint))
                    throw new InvalidOperationException("Public registration canary requires the Notify client certificate transport.");
            }

            if (enabled || requireCohort)
            {
                var emails = canary.GetSection("AllowedEmails").Get<string[]>() ?? [];
                if (emails.Length > 100 || (enabled && emails.Length == 0))
                    throw new InvalidOperationException("Public registration canary requires 1 to 100 addresses while registration is open, and at most 100 otherwise.");
                var format = new EmailAddressAttribute();
                foreach (var email in emails)
                {
                    var trimmed = email?.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.Length > 256 || trimmed.Any(char.IsWhiteSpace) ||
                        !format.IsValid(trimmed) || !policy.allowedEmails.Add(UserService.Normalize(trimmed)!))
                        throw new InvalidOperationException("Public registration canary has an invalid or duplicate allowed address.");
                }
            }
            return policy;
        }

        if (pilotEnabled || pilotClient is not null)
        {
            if (!ValidClient(pilotClient) || !environment.IsDevelopment() ||
                !Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || !uri.IsLoopback)
                throw new InvalidOperationException("Public registration pilot requires Development, a loopback issuer and a designated client.");
        }
        return new PublicRegistrationPolicy { clientId = pilotClient, Enabled = pilotEnabled };
    }

    internal static bool Allows(PublicRegistrationPolicy? policy, PandaUser user, string? requestedClient, IEnumerable<string> scopes)
    {
        var designated = policy?.clientId is { } client && requestedClient == client;
        if (policy is { RequireCohortForSignIn: true } && designated)
            return user.IsPublicSelfRegistered && user.EmailConfirmed &&
                user.Email is { } email && policy.Accepts(email) && scopes.SequenceEqual([Scopes.OpenId]);

        return !user.IsPublicSelfRegistered || (designated && scopes.SequenceEqual([Scopes.OpenId]));
    }

    internal bool Accepts(string email) => IsCanary
        ? allowedEmails.Contains(UserService.Normalize(email)!)
        : email.EndsWith(".test", StringComparison.OrdinalIgnoreCase);

    internal bool ShowsRegistrationLink(string? returnUrl)
    {
        if (!Enabled || !IsCanary) return Enabled;
        const string authorizationPath = "/connect/authorize?";
        return returnUrl?.StartsWith(authorizationPath, StringComparison.Ordinal) == true &&
            QueryHelpers.ParseQuery(returnUrl[(authorizationPath.Length - 1)..]).TryGetValue("client_id", out var client) &&
            client.Count == 1 && client[0] == clientId;
    }

    private static bool IsHttpsEndpoint(string endpoint)
        => Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
            !string.IsNullOrWhiteSpace(uri.Host) && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    private static bool ValidClient(string? value)
        => !string.IsNullOrWhiteSpace(value) && value.Length <= 100 && !value.Any(char.IsWhiteSpace);
}
