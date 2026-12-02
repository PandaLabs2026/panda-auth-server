namespace PandaAuth.Server.Domain;

internal sealed class RegisteredApplicationRoleGrant
{
    internal const string PrimaryKey = "PK_panda_application_role_grants";

    public required string ApplicationKey { get; init; }
    public required string RoleKey { get; init; }
    public required string Subject { get; init; }
    public Guid? QualificationId { get; set; }
    public string? QualificationProvider { get; set; }
}
