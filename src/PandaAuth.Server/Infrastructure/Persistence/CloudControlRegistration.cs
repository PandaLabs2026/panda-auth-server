using System.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Persistence;

internal static class CloudControlRegistration
{
    private static readonly string[] ConsoleReadAndCheckScopes =
        [CloudControlScopes.ResourcesRead, CloudControlScopes.HealthCheck];
    private static readonly string[] ExecutorDelta =
        [CloudControlScopes.ResourcesManage, PandaAuthScopes.FleetPlatformOperate, PandaAuthScopes.FleetApprove];
    private static readonly string[] ExecutorScopes = [.. ConsoleReadAndCheckScopes, .. ExecutorDelta];
    private static readonly IReadOnlyDictionary<string,string[]> ExecutorProfile =
        new Dictionary<string,string[]>(StringComparer.Ordinal) { [FirstPartyClients.CloudConsoleWeb] = ExecutorScopes };

    private static readonly IReadOnlyDictionary<string,string[]> ConsoleReadAndCheckProfile =
        new Dictionary<string,string[]>(StringComparer.Ordinal)
        {
            [FirstPartyClients.CloudConsoleWeb] = ConsoleReadAndCheckScopes,
        };

    private static readonly IReadOnlyDictionary<string,string[]> FullProfile = new Dictionary<string,string[]>(StringComparer.Ordinal)
    {
        [FirstPartyClients.CloudConsoleWeb]=[CloudControlScopes.ResourcesRead,CloudControlScopes.ResourcesManage,CloudControlScopes.HealthCheck,
            PandaAuthScopes.FleetServerManage,PandaAuthScopes.FleetPlatformOperate,PandaAuthScopes.FleetApprove],
        [FirstPartyClients.FleetAdminWeb]=[CloudControlScopes.HealthCheck],
        [FirstPartyClients.CloudOperationWeb]=[CloudControlScopes.SummaryRead],
    };

    internal static IReadOnlyList<string> ScopeNames(CloudControlOptions options) =>
        options.ConsoleExecutorHealthOnly ? [.. ConsoleReadAndCheckScopes, CloudControlScopes.ResourcesManage] :
        options.ConsoleReadAndCheckOnly ? ConsoleReadAndCheckScopes : CloudControlScopes.All;

    internal static void Validate(AuthOptions options)
    {
        if (options.CloudControl.ConsoleReadAndCheckOnly && options.CloudControl.ConsoleExecutorHealthOnly)
            throw new InvalidOperationException("CLOUD_CONTROL_PROFILE_CONFLICT");
        if(options.CloudControl.Enabled && options.Issuer!=CloudConfigScopes.Issuer)
            throw new InvalidOperationException("CLOUD_CONTROL_ISSUER_INVALID");
    }

    internal static async Task<(int Scopes, int Permissions)> ApplyOnlyAsync(IServiceProvider services,
        AuthOptions options, bool audit = false, ConsoleBatch? batch = null)
    {
        Validate(options);
        if(!options.CloudControl.Enabled)throw new InvalidOperationException("CLOUD_CONTROL_REGISTRATION_CLOSED");
        var db=services.GetRequiredService<PandaAuthDbContext>();
        if(!db.Database.IsRelational())throw new InvalidOperationException("CLOUD_CONTROL_RELATIONAL_REQUIRED");
        await using var transaction=await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        if (audit)
            await db.Database.ExecuteSqlRawAsync("SET TRANSACTION READ ONLY");
        if (batch != null)
            await db.Database.ExecuteSqlRawAsync("""
                LOCK TABLE public."OpenIddictApplications", public."OpenIddictScopes" IN SHARE ROW EXCLUSIVE MODE NOWAIT
                """);
        var apps=services.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes=services.GetRequiredService<IOpenIddictScopeManager>();
        var api=await apps.FindByClientIdAsync(FirstPartyClients.FleetApi)
            ??throw new InvalidOperationException("CLOUD_CONTROL_EXISTING_API_REQUIRED");
        if(!await apps.HasClientTypeAsync(api,ClientTypes.Confidential)||!await apps.HasPermissionAsync(api,Permissions.Endpoints.Introspection))
            throw new InvalidOperationException("CLOUD_CONTROL_API_DRIFT");
        var health = options.CloudControl.ConsoleExecutorHealthOnly;
        if (health && !audit && batch is null) throw new InvalidOperationException("CLOUD_CONTROL_BATCH_REQUIRED");
        var consoleOnly = options.CloudControl.ConsoleReadAndCheckOnly || health;
        var profiles = health ? ExecutorProfile : consoleOnly ? ConsoleReadAndCheckProfile : FullProfile;
        IReadOnlyList<string> scopeNames = health ? ExecutorScopes : ScopeNames(options.CloudControl);
        if (consoleOnly)
        {
            // Fleet permissions can already belong to legacy clients. Only the Cloud scopes are exclusive.
            var consolePermissions = ScopeNames(options.CloudControl).Select(name => Permissions.Prefixes.Scope + name).ToHashSet(StringComparer.Ordinal);
            await foreach (var app in apps.ListAsync())
            {
                if (await apps.GetClientIdAsync(app) != FirstPartyClients.CloudConsoleWeb
                    && (await apps.GetPermissionsAsync(app)).Any(consolePermissions.Contains))
                    throw new InvalidOperationException("CLOUD_CONTROL_CONSOLE_SCOPE_CLIENT_DRIFT");
            }
        }

        var clients=new Dictionary<string,object>(StringComparer.Ordinal);
        var permissions=new Dictionary<string,HashSet<string>>(StringComparer.Ordinal);
        var related=CloudControlScopes.All.Concat(PandaAuthScopes.FleetAll).Select(name=>Permissions.Prefixes.Scope+name).ToHashSet(StringComparer.Ordinal);
        foreach(var (id,additions) in profiles)
        {
            var app=await apps.FindByClientIdAsync(id)??throw new InvalidOperationException("CLOUD_CONTROL_EXISTING_WEB_REQUIRED");
            var current=(await apps.GetPermissionsAsync(app)).ToHashSet(StringComparer.Ordinal);
            var required=new[]{Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,Permissions.ResponseTypes.Code};
            var allowed=additions.Concat(id==FirstPartyClients.FleetAdminWeb?PandaAuthScopes.FleetAll:[])
                .Select(name=>Permissions.Prefixes.Scope+name).ToHashSet(StringComparer.Ordinal);
            // The existing Operation Web client introspects its own session token.
            var unexpectedIntrospection = id != FirstPartyClients.CloudOperationWeb
                && current.Contains(Permissions.Endpoints.Introspection);
            if(!await apps.HasClientTypeAsync(app,ClientTypes.Confidential)||required.Any(permission=>!current.Contains(permission))
                ||!await apps.HasRequirementAsync(app,Requirements.Features.ProofKeyForCodeExchange)
                ||current.Contains(Permissions.GrantTypes.ClientCredentials)||unexpectedIntrospection
                ||current.Any(permission=>related.Contains(permission)&&!allowed.Contains(permission)))
                throw new InvalidOperationException("CLOUD_CONTROL_WEB_DRIFT");
            clients[id]=app;permissions[id]=current;
        }
        // The full profile adds Fleet permissions and requires their existing definitions.
        if (!consoleOnly)
        {
            foreach(var name in PandaAuthScopes.FleetAll)
            {
                var scope=await scopes.FindByNameAsync(name)??throw new InvalidOperationException("CLOUD_CONTROL_FLEET_SCOPE_REQUIRED");
                if(!(await scopes.GetResourcesAsync(scope)).ToHashSet(StringComparer.Ordinal).SetEquals([CloudControlScopes.Audience]))
                    throw new InvalidOperationException("CLOUD_CONTROL_SCOPE_RESOURCE_DRIFT");
            }
        }
        var missing=new List<string>();
        foreach(var name in scopeNames)
        {
            var scope=await scopes.FindByNameAsync(name);
            if(scope is null)missing.Add(name);
            else if(!(await scopes.GetResourcesAsync(scope)).ToHashSet(StringComparer.Ordinal).SetEquals([CloudControlScopes.Audience]))
                throw new InvalidOperationException("CLOUD_CONTROL_SCOPE_RESOURCE_DRIFT");
        }
        ConsoleBatch.State? before = null;
        if (audit || batch != null)
        {
            if (!consoleOnly) throw new InvalidOperationException();
            var current = permissions[FirstPartyClients.CloudConsoleWeb];
            var absent = scopeNames.Where(name => !current.Contains(Permissions.Prefixes.Scope + name)).ToArray();
            if (health)
            {
                // Never provision Fleet definitions, bootstrap a missing reader or adopt a partial write grant.
                if (missing.Any(name => name != CloudControlScopes.ResourcesManage))
                    throw new InvalidOperationException("CLOUD_CONTROL_FLEET_SCOPE_REQUIRED");
                var beforeGrant = absent.SequenceEqual(ExecutorDelta);
                var afterGrant = absent.Length == 0 && missing.Count == 0;
                if (!(audit ? beforeGrant || afterGrant : batch!.Recovery is null ? beforeGrant : afterGrant))
                    throw new InvalidOperationException("CLOUD_CONTROL_WEB_DRIFT");
                if (batch?.Recovery is { } restore &&
                    (!restore.Before.MissingPermissions.SequenceEqual(ExecutorDelta) ||
                     restore.Before.MissingScopes.Any(name => name != CloudControlScopes.ResourcesManage)))
                    throw new InvalidOperationException("CLOUD_CONTROL_WEB_DRIFT");
            }
            if (audit) return (scopeNames.Count - missing.Count, scopeNames.Count - absent.Length);
            before = await ConsoleBatch.Capture(db, missing.ToArray(), absent, exact: batch!.Recovery != null, health: health);
            if (batch!.Recovery is { } receipt)
            {
                await batch.RestoreAsync(db, before, apps, clients[FirstPartyClients.CloudConsoleWeb], scopes, scopeNames, health);
                await transaction.CommitAsync();
                return (scopeNames.Count - receipt.Before.MissingScopes.Length,
                    scopeNames.Count - receipt.Before.MissingPermissions.Length);
            }
        }
        foreach(var name in missing)
            await scopes.CreateAsync(new OpenIddictScopeDescriptor {Name=name,Resources={CloudControlScopes.Audience}});
        foreach(var (id,additions) in profiles)
        {
            var added=additions.Select(name=>Permissions.Prefixes.Scope+name).Where(permission=>!permissions[id].Contains(permission)).ToArray();
            if(added.Length==0)continue;
            var descriptor=new OpenIddictApplicationDescriptor();await apps.PopulateAsync(descriptor,clients[id]);
            foreach(var permission in added)descriptor.Permissions.Add(permission);
            // Populate back into the existing entity; never hash a stored credential as plaintext.
            await apps.PopulateAsync(clients[id],descriptor);await apps.UpdateAsync(clients[id]);
        }
        if (batch != null)
            batch.Seal(before!, await ConsoleBatch.Capture(db, [], [], exact: true, health: health));
        await transaction.CommitAsync();
        return (scopeNames.Count, scopeNames.Count);
    }
}
