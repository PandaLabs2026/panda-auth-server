namespace PandaAuth.Server.Domain;

internal sealed class RegisteredApplicationAdministrator
{
    internal const string PrimaryKey = "PK_panda_application_administrators";

    public required string ApplicationKey { get; init; }
    public required string Subject { get; init; }
}
