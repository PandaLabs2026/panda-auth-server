using PandaAuth.Shared;

namespace PandaAuth.Server.Domain;

// An immutable operation is both the versioned grant state and its audit record.
internal sealed class TenantApplicationAdminOperation
{
    internal const string TableName = "panda_tenant_application_admin_operations";

    public required string Tenant { get; init; }
    public required string InstanceKey { get; init; }
    public required string Subject { get; init; }
    public required string ActorSubject { get; init; }
    public required Guid OperationId { get; init; }
    public required long Revision { get; init; }
    public required bool Active { get; init; }
    public required Guid? QualificationId { get; init; }
    public required DateTimeOffset OccurredAt { get; init; }

    internal TenantApplicationAdminState State => new(Active, Revision);
}
