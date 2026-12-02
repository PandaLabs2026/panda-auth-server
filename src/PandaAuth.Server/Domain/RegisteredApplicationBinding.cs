namespace PandaAuth.Server.Domain;

internal sealed class RegisteredApplicationBinding
{
    internal const string PrimaryKey = "PK_panda_application_bindings";
    internal const string Client = "client";
    internal const string Resource = "resource";

    public required string ApplicationKey { get; init; }
    public required string Kind { get; init; }
    public required string Identifier { get; init; }
    public string? ClientRecordId { get; init; }
}
