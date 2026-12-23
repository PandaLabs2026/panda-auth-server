using PandaAuth.Shared;

namespace PandaAuth.Server.Domain;

// A row alone never grants access or replaces authentication.
public sealed class AccountBrowserSession
{
    public required string SessionIdHash { get; init; }
    public required string UserId { get; init; }
    public required string SecurityVersion { get; init; }
    public string? MfaMethod { get; set; }
    public long? MfaVerifiedAt { get; set; }
    public long? MfaEventVersion { get; set; }
    public long? PlatformVersion { get; init; }
    public DateTimeOffset? FirstSignedInAt { get; init; }
    public DateTimeOffset? LastValidatedAt { get; set; }
    public SessionSystem? SystemCategory { get; init; }
    public SessionBrowser? BrowserCategory { get; init; }
    public DateTimeOffset ExpiresAt { get; set; }
}
