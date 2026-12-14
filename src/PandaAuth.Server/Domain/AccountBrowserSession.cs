namespace PandaAuth.Server.Domain;

// Directory projection only. A row never grants access or replaces cookie validation.
public sealed class AccountBrowserSession
{
    public required string SessionIdHash { get; init; }
    public required string UserId { get; init; }
    public required string SecurityVersion { get; init; }
    public long? PlatformVersion { get; init; }
    public DateTimeOffset ExpiresAt { get; set; }
}
