namespace PandaAuth.Server.Domain;

/// <summary>A mailbox proof bound to a single protected authorization transaction.</summary>
public sealed class PublicRegistrationChallenge
{
    public Guid Id { get; init; }
    public Guid TransactionId { get; init; }
    public required string Email { get; init; }
    public required string NormalizedEmail { get; init; }
    public required string ProofHash { get; init; }
    public DateTimeOffset IssuedAt { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? ResultIssuedAt { get; set; }
}
