using PandaAuth.Shared;

namespace PandaAuth.Server.Domain;

internal sealed class ApplicationGrant
{
    internal const string AccountAdmin = PandaAuthAdminApi.AccountAdminApplication;
    internal const string PandaMadeAdmin = PandaAuthAdminApi.PandaMadeAdminApplication;
    internal const string CloudConsole = PandaAuthAdminApi.CloudConsoleApplication;
    internal const string IdentityAdmin = PandaAuthAdminApi.IdentityAdminApplication;

    public required string UserId { get; init; }
    public required string ApplicationKey { get; init; }
    public bool Enabled { get; private set; }
    public long Version { get; private set; }
    public DateTimeOffset GrantedAt { get; private set; }
    public string GrantedBy { get; private set; } = null!;
    public DateTimeOffset? RevokedAt { get; private set; }
    public string? RevokedBy { get; private set; }

    internal bool Accepts(long version) => Enabled && Version > 0 && Version == version;

    internal void Change(bool enabled, string actor, DateTimeOffset now)
    {
        if (Enabled == enabled) throw new InvalidOperationException("Grant state is unchanged.");
        Version = checked(Version + 1);
        Enabled = enabled;
        if (enabled)
        {
            GrantedAt = now;
            GrantedBy = actor;
            RevokedAt = null;
            RevokedBy = null;
        }
        else
        {
            RevokedAt = now;
            RevokedBy = actor;
        }
    }
}
