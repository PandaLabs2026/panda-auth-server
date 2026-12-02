namespace PandaAuth.Server.Domain;

internal sealed class RegisteredApplication
{
    internal const string PrimaryKey = "PK_panda_registered_applications";
    internal const string DraftStatus = "draft";

    public required string Key { get; init; }
    public required string DisplayName { get; init; }
    public required string AdminUrl { get; init; }
    public string Status { get; init; } = DraftStatus;
}
