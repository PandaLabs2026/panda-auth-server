namespace PandaAuth.IdentityWorkspace;

internal sealed record WorkspaceSettings(Uri PublicOrigin, Uri Issuer, Uri ShellOrigin, Uri AuthApiOrigin,
    string ShellSecret, string ClientSecret, string KeyDirectory, string? ActionChannelSecret, bool GrantMigrationOnly = false,
    bool GrantActionsOnly = false, bool SingleAdminMigration = false, bool InlineRoles = false, bool EmailActivationUsers = false, bool CloudRoleOnly = false)
{
    internal bool GrantsOnly => GrantMigrationOnly || GrantActionsOnly;

    public static WorkspaceSettings Read(IConfiguration config)
    {
        string Required(string name) => config["IdentityWorkspace:" + name] is { Length: > 0 } value
            ? value : throw new InvalidOperationException("Required identity workspace setting is missing.");

        var origin = Origin(Required("PublicOrigin"));
        var issuer = Origin(Required("Issuer"));
        var shell = Origin(Required("ShellOrigin"), loopback: true);
        var api = Origin(Required("AuthApiOrigin"), loopback: true);
        var keys = Required("KeyDirectory");
        var shellSecret = Required("ShellSecret");
        var clientSecret = Required("ClientSecret");
        var actionSecret = config["IdentityWorkspace:ActionChannelSecret"];
        if (!Path.IsPathFullyQualified(keys) || !Directory.Exists(keys)
            || shellSecret.Length < 43 || shellSecret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_')
            || clientSecret == shellSecret)
            throw new InvalidOperationException("Identity workspace needs dedicated keys and credentials.");
        if (actionSecret is not null && (actionSecret.Length is < 43 or > 128
            || actionSecret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_')
            || actionSecret == shellSecret || actionSecret == clientSecret))
            throw new InvalidOperationException("Identity actions need a dedicated credential.");
        var migration = config.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly");
        var actions = config.GetValue<bool>("IdentityWorkspace:GrantActionsOnly");
        var single = config.GetValue<bool>("IdentityWorkspace:SingleAdminMigration");
        if (single && (!migration || actionSecret is null)) throw new InvalidOperationException("Single-admin migration needs the migration channel.");
        if (migration && actions) throw new InvalidOperationException("Grant modes are mutually exclusive.");
        var inlineRoles = config.GetValue<bool>("IdentityWorkspace:InlineRoles");
        var emailActivationUsers = config.GetValue<bool>("IdentityWorkspace:EmailActivationUsers");
        if (emailActivationUsers && (actionSecret is null || migration || actions || inlineRoles))
            throw new InvalidOperationException("Pending-user creation needs a dedicated action mode.");
        var cloud = config.GetValue<bool>("IdentityWorkspace:CloudRoleOnly");
        if (cloud && (actionSecret is null || migration || actions || single || inlineRoles || emailActivationUsers))
            throw new InvalidOperationException("Cloud self role changes require a dedicated action mode.");
        return new(origin, issuer, shell, api, shellSecret, clientSecret, keys, actionSecret, migration, actions, single,
            !migration && !actions && inlineRoles, emailActivationUsers, cloud);
    }

    private static Uri Origin(string value, bool loopback = false)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.AbsolutePath != "/" ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            (loopback ? uri.Scheme != "http" || !uri.IsLoopback : uri.Scheme != "https"))
            throw new InvalidOperationException("Invalid identity workspace origin.");
        return uri;
    }
}
