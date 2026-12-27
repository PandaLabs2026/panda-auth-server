namespace PandaAuth.Server.Domain;

public sealed class PublicAccountTimeZone
{
    public required string UserId { get; init; }
    public required string TimeZoneId { get; set; }
}
