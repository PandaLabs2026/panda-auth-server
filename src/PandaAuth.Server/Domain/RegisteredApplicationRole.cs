namespace PandaAuth.Server.Domain;

internal sealed class RegisteredApplicationRole
{
    internal const string PrimaryKey = "PK_panda_application_roles";

    public required string ApplicationKey { get; init; }
    public required string RoleKey { get; init; }
    public required string DisplayName { get; set; }
    public string? Description { get; set; }
    public bool Protected { get; init; }
    public List<RegisteredApplicationRoleResource> Resources { get; } = [];
}

internal sealed class RegisteredApplicationRoleResource
{
    internal const string PrimaryKey = "PK_panda_application_role_resources";
    internal const string BindingForeignKey = "FK_application_role_resource_binding";

    public required string ApplicationKey { get; init; }
    public required string RoleKey { get; init; }
    public required string Audience { get; init; }
    public string Kind { get; init; } = RegisteredApplicationBinding.Resource;
}

internal sealed class RegisteredApplicationRoleDelegation
{
    internal const string PrimaryKey = "PK_panda_application_role_delegations";

    public required string ApplicationKey { get; init; }
    public required string Subject { get; init; }
    public required string RoleKey { get; init; }
}
