namespace PandaAuth.Server.Domain;

// One delivery per authoritative event. Terminal rows retain no recipient and
// disappear with the event under the existing security retention policy.
internal sealed class NewEnvironmentNotice
{
    public Guid EventId { get; init; }
    public long SecurityEventId { get; init; }
    public required SecurityEvent Event { get; init; }
    public string? ProtectedRecipient { get; set; }
    public string? Language { get; set; }
    public DateTimeOffset? AvailableAt { get; set; }
    public Guid? Lease { get; set; }
    public bool? Accepted { get; set; }
}
