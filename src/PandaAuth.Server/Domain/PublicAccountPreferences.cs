namespace PandaAuth.Server.Domain;

public sealed class PublicAccountPreferences
{
    public required string UserId { get; init; }
    public required string Language { get; set; }
}
