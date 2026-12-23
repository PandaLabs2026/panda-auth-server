using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

public sealed record HostedAdminActionRequest(string Operation, string TargetId,
    string[]? Roles, string ShellSession, string ReturnState, AdminApplicationChange? Change = null);

internal sealed record HostedAdminAction(Guid Id, string Operation, string TargetId,
    string[]? Roles, string Actor, string LoginSession, string ShellSession, string ReturnState, string? GrantVersion = null,
    AdminApplicationChange? Change = null, string? MigrationDigest = null, CloudRoleSnapshot? Cloud = null)
{
    public Dictionary<string, string?>? GrantParameters => Cloud is not null
        ? new() { ["action"] = Id.ToString("N"), ["version"] = Cloud.Version, ["revision"] = Cloud.Revision,
            ["roleId"] = Cloud.RoleId, ["login"] = LoginSession, ["shell"] = ShellSession }
        : Change is not null
        ? new()
        {
            ["applicationKey"] = Change.ApplicationKey,
            ["enabled"] = Change.Enabled ? "true" : "false",
            ["expectedVersion"] = Change.ExpectedVersion.ToString(System.Globalization.CultureInfo.InvariantCulture),
        }
        : Roles is null
        ? null : new() { ["roles"] = string.Join(",", Roles) };
}

internal sealed record HostedRotationResult(HostedAdminAction Action, Guid ResultId);

public sealed class HostedAdminActionTickets(IDataProtectionProvider provider, IConfiguration configuration)
{
    private readonly ITimeLimitedDataProtector protector = provider
        .CreateProtector("PandaAuth.HostedAdminAction.v1").ToTimeLimitedDataProtector();
    private readonly IDataProtector rotation = provider.CreateProtector("PandaAuth.HostedAdminRotation.v1");

    internal bool WorkspaceEnabled => ApplicationGrantValidation.IdentityEnabled(configuration, PandaAuthAdminApi.ClientId);

    internal bool CloudMode => AllowedOperation(MfaOperations.CloudSelfAdd);

    private bool PendingUsersOnly => configuration.GetValue<bool>("IdentityWorkspace:EmailActivationUsers");

    internal bool AdmitHostedOperations(HttpContext context) => !PendingUsersOnly && AdmitWorkspace(context);

    private bool AllowedOperation(string operation)
    {
        if (PendingUsersOnly) return false;
        var migration = configuration.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly");
        var actions = configuration.GetValue<bool>("IdentityWorkspace:GrantActionsOnly");
        if (configuration.GetValue<bool>("IdentityWorkspace:CloudRoleOnly"))
            return HostedCloudRole.IsOperation(operation) && WorkspaceEnabled && !migration && !actions &&
                !configuration.GetValue<bool>("IdentityWorkspace:SingleAdminMigration");
        if (HostedCloudRole.IsOperation(operation)) return false;
        if (configuration.GetValue<bool>("IdentityWorkspace:SingleAdminMigration"))
            return migration && !actions && !WorkspaceEnabled && operation == MfaOperations.AdminMigrateOwnGrants;
        if (operation == MfaOperations.AdminMigrateOwnGrants) return false;
        if (operation != MfaOperations.AdminSetApplicationGrant) return !migration && !actions;
        return migration != actions && actions == WorkspaceEnabled;
    }

    private bool MatchesMode(HostedAdminAction action) =>
        AllowedOperation(action.Operation) &&
        WorkspaceEnabled == (action.GrantVersion?.StartsWith("workspace:", StringComparison.Ordinal) == true);

    internal bool AdmitWorkspace(HttpContext context)
    {
        var expected = configuration["IdentityWorkspace:ActionChannelSecret"];
        var provided = context.Request.Headers["X-Panda-Identity-Workspace"];
        return expected is { Length: >= 43 and <= 128 }
            && context.Connection.RemoteIpAddress is { } ip && System.Net.IPAddress.IsLoopback(ip)
            && provided.Count == 1 && provided[0] is { } value && value.Length == expected.Length
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(value), Encoding.UTF8.GetBytes(expected));
    }

    internal HostedAdminAction? Freeze(ClaimsPrincipal actor, HostedAdminActionRequest request)
    {
        if (actor.FindFirstValue("sub") is not { Length: > 0 and <= 450 } subject
            || !Guid.TryParseExact(LoginSession(actor), "N", out var login)
            || request.TargetId is not { Length: > 0 and <= 450 }
            || request.TargetId != request.TargetId.Trim() || request.TargetId.Any(char.IsControl)
            || request.ShellSession is not { Length: 64 } || !request.ShellSession.All(char.IsAsciiHexDigitUpper)
            || request.ReturnState is not { Length: 43 }
            || request.ReturnState.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            return null;

        if (!AllowedOperation(request.Operation)) return null;
        if (request.Operation != MfaOperations.AdminSetApplicationGrant && request.Change is not null) return null;
        string[]? roles = null;
        if (request.Operation == MfaOperations.AdminMigrateOwnGrants || HostedCloudRole.IsOperation(request.Operation))
        {
            if (subject != request.TargetId || request.Roles is not null) return null;
        }
        else if (request.Operation == MfaOperations.AdminUpdateRoles)
        {
            if (request.Roles is not { Length: <= 32 } || request.Roles.Any(role =>
                role is not { Length: > 0 and <= 120 } || role.Trim() != role
                || role.Contains(',') || role.Any(char.IsControl))
                || request.Roles.Distinct(StringComparer.OrdinalIgnoreCase).Count() != request.Roles.Length)
                return null;
            roles = request.Roles.Order(StringComparer.Ordinal).ToArray();
        }
        else if (request.Operation == MfaOperations.AdminSetApplicationGrant)
        {
            if (!AdminUsersController.MayManageGrants(configuration, subject) ||
                subject == request.TargetId || request.Roles is not null ||
                request.Change is not { ExpectedVersion: >= 0,
                    ApplicationKey: PandaAuthAdminApi.AccountAdminApplication or PandaAuthAdminApi.IdentityAdminApplication or PandaAuthAdminApi.CloudConsoleApplication or PandaAuthAdminApi.PandaMadeAdminApplication } ||
                !AdminUsersController.CanChangeGrant(configuration, actor, request.TargetId,
                    request.Change.ApplicationKey, request.Change.Enabled, request.Change.ExpectedVersion))
                return null;
        }
        else if (request.Operation != MfaOperations.AdminRotateSecret || request.Roles is not null)
        {
            return null;
        }

        var versions = actor.FindAll(ApplicationGrantValidation.VersionClaim).ToArray();
        if (versions.Length > 1 || WorkspaceEnabled != ApplicationGrantValidation.IdentityTicket(actor)) return null;
        return new HostedAdminAction(Guid.Empty, request.Operation, request.TargetId,
            roles, subject, login.ToString("N"), request.ShellSession, request.ReturnState, versions.SingleOrDefault()?.Value, request.Change);
    }

    internal string Seal(HostedAdminAction action) =>
        protector.Protect(JsonSerializer.Serialize(action), TimeSpan.FromMinutes(5));

    internal HostedAdminAction? Read(ClaimsPrincipal browser, string? ticket) =>
        ReadFor(browser, browser.FindFirstValue(ClaimTypes.NameIdentifier), ticket);

    internal HostedAdminAction? ReadForWorkspace(ClaimsPrincipal actor, string? ticket) =>
        ReadFor(actor, actor.FindFirstValue("sub"), ticket) is { } action &&
        actor.FindAll(ApplicationGrantValidation.VersionClaim).Select(c => c.Value)
            .SequenceEqual(action.GrantVersion is null ? [] : new[] { action.GrantVersion }) ? action : null;

    internal string SealRotationGrant(HostedAdminAction action, Guid grant) => RotationProtector("grant", action)
        .ToTimeLimitedDataProtector().Protect(grant.ToString("N"), TimeSpan.FromMinutes(2));

    internal bool ReadRotationGrant(HostedAdminAction action, string? handle, out Guid grant)
    {
        grant = default;
        if (handle is not { Length: > 0 and <= 1024 }) return false;
        try { return Guid.TryParseExact(RotationProtector("grant", action).ToTimeLimitedDataProtector().Unprotect(handle), "N", out grant); }
        catch (CryptographicException) { return false; }
    }

    internal string SealRotationResult(HostedAdminAction action, Guid result) => rotation.CreateProtector("result")
        .ToTimeLimitedDataProtector().Protect(JsonSerializer.Serialize(new HostedRotationResult(action, result)), TimeSpan.FromMinutes(2));

    internal HostedRotationResult? ReadRotationResult(ClaimsPrincipal browser, string? handle)
    {
        if (configuration["IdentityWorkspace:ActionChannelSecret"] is not { Length: >= 43 and <= 128 }
            || browser.Identity?.IsAuthenticated != true || handle is not { Length: > 0 and <= 16384 }) return null;
        try
        {
            var result = JsonSerializer.Deserialize<HostedRotationResult>(rotation.CreateProtector("result")
                .ToTimeLimitedDataProtector().Unprotect(handle));
            return result is { ResultId: var id, Action.Operation: MfaOperations.AdminRotateSecret } && id != Guid.Empty
                && MatchesMode(result.Action) && result.Action.LoginSession == LoginSession(browser)
                && result.Action.Actor == browser.FindFirstValue(ClaimTypes.NameIdentifier) ? result : null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException) { return null; }
    }

    internal byte[] ProtectRotationSecret(HostedAdminAction action, string secret) =>
        Encoding.ASCII.GetBytes(RotationProtector("secret", action).Protect(secret));

    internal string ReadRotationSecret(HostedAdminAction action, byte[] secret) =>
        RotationProtector("secret", action).Unprotect(Encoding.ASCII.GetString(secret));

    private IDataProtector RotationProtector(string purpose, HostedAdminAction action) =>
        rotation.CreateProtector(purpose, action.Id.ToString("N"));

    private HostedAdminAction? ReadFor(ClaimsPrincipal principal, string? subject, string? ticket)
    {
        if (configuration["IdentityWorkspace:ActionChannelSecret"] is not { Length: >= 43 and <= 128 }
            || principal.Identity?.IsAuthenticated != true || ticket is not { Length: > 0 and <= 16384 }
            || LoginSession(principal) is not { } login)
            return null;

        try
        {
            var action = JsonSerializer.Deserialize<HostedAdminAction>(protector.Unprotect(ticket));
            return action is not null && MatchesMode(action) && action.Id != Guid.Empty && action.LoginSession == login
                && action.Actor == subject ? action : null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static string? LoginSession(ClaimsPrincipal principal)
    {
        var sessions = principal.FindAll(PandaAuthClaims.SsoSessionId).Select(claim => claim.Value).ToArray();
        return sessions is [var session] ? session : null;
    }
}
