namespace PandaAuth.Server.Domain;

public sealed class PublicAccountNumber
{
    public string UserId { get; private set; } = null!;
    public Guid Number { get; private set; }
}
