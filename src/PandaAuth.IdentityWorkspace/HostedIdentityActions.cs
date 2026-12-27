using PandaAuth.Shared;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Caching.Memory;

namespace PandaAuth.IdentityWorkspace;

internal sealed class HostedIdentityActions(WorkspaceSettings settings, AccountShell shell,
    IMemoryCache pending, IHttpClientFactory clients, ILogger<HostedIdentityActions> logger)
{
    private const string MigrateOwn = "admin.users.migrate-approved-grants";
    private const string SetGrant = "admin.users.set-application-grant";
    private const string UpdateRoles = "admin.users.update-roles";
    private const string RotateSecret = "admin.clients.rotate-secret";
    private const string PreparePath = "/admin-api/hosted-actions";

    public async Task<IResult> CsrfAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        var binding = await ActiveAsync(context, identity);
        if (settings.CloudRoleOnly)
        {
            if (binding.Binding is null) return Results.StatusCode(binding.Status);
            using var response = await SendAsync(context, HttpMethod.Get, PreparePath + "/cloud-role", identity);
            if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
            var status = await ReadAsync<CloudStatus>(response.Content, context.RequestAborted);
            if (status?.Enabled is not bool assigned) return Results.StatusCode(503);
            var confirmed = await ActiveAsync(context, identity);
            if (confirmed.Binding != binding.Binding) return Results.StatusCode(403);
            return Results.Ok(new { csrf = csrf.GetAndStoreTokens(context).RequestToken,
                settings.CloudRoleOnly, cloudAssigned = assigned });
        }
        return binding.Binding is null ? Results.StatusCode(binding.Status)
            : Results.Ok(new { csrf = csrf.GetAndStoreTokens(context).RequestToken, settings.GrantMigrationOnly, settings.GrantActionsOnly, settings.SingleAdminMigration, settings.InlineRoles, settings.EmailActivationUsers, settings.CloudRoleOnly });
    }

    public async Task<IResult> CreateUserAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!settings.EmailActivationUsers || settings.GrantsOnly) return Results.NotFound();
        if (!await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var input = await ReadAsync<AdminCreateUserV2Request>(context.Request, context.RequestAborted);
        if (input?.Email is not { Length: > 0 and <= 254 } email || email != email.Trim() || input.DisplayName != null)
            return Results.BadRequest();
        var current = await ActiveAsync(context, identity);
        if (current.Binding is null) return Results.StatusCode(current.Status);
        using var response = await SendAsync(context, HttpMethod.Post, "/admin-api/hosted-actions/users", identity, input);
        if ((int)response.StatusCode == 428) return Results.StatusCode(428);
        return response.StatusCode == HttpStatusCode.OK ? Results.Ok(new { pending = true }) : BackendStatus(response);
    }

    public async Task<IResult> ReadRolesAsync(string targetId, HttpContext context, AuthenticateResult identity)
    {
        if (!ValidTarget(targetId)) return Results.BadRequest();
        var current = await ActiveAsync(context, identity);
        if (current.Binding is null) return Results.StatusCode(current.Status);
        using var response = await SendAsync(context, HttpMethod.Get, "/admin-api/v2/users/" + targetId, identity);
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var detail = await ReadAsync<RoleDetail>(response.Content, context.RequestAborted);
        if (detail is not { Roles: not null } || detail.Id != targetId) return Results.StatusCode(503);
        var confirmed = await ActiveAsync(context, identity);
        return confirmed.Binding is null ? Results.StatusCode(confirmed.Status) : Results.Ok(new { detail.Roles });
    }

    public async Task<IResult> PrepareAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf, bool preview = false)
    {
        if (!await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding) return Results.StatusCode(current.Status);
        var change = await ReadAsync<RoleChange>(context.Request, context.RequestAborted);
        if (change?.TargetId is not { } target || !ValidTarget(target)
            || change.Roles is not { Length: <= 32 } roles || roles.Any(role => role is not { Length: > 0 and <= 120 }
                || role != role.Trim() || role.Contains(',') || role.Any(char.IsControl))
            || roles.Distinct(StringComparer.OrdinalIgnoreCase).Count() != roles.Length)
            return Results.BadRequest();

        var ordered = roles.Order(StringComparer.Ordinal).ToArray();
        if (!preview) return await BeginAsync(context, identity, binding, UpdateRoles, target, ordered);
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath + "/roles/preview", identity,
            new { Operation = UpdateRoles, TargetId = target, Roles = ordered, ShellSession = binding.Session,
                ReturnState = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)) });
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var result = await ReadAsync<RolePreview>(response.Content, context.RequestAborted);
        // Older clients expect a destination immediately. New clients request it only on explicit continuation.
        if (result?.Mode == "hosted")
            return change.DeferHosted ? Results.Ok(new { mode = "hosted" })
                : await BeginAsync(context, identity, binding, UpdateRoles, target, ordered);
        if (result?.Mode == "stepUp") return Results.Ok(new { mode = "stepUp" });
        return result is { Mode: "inline", OperationId: not null, Added: not null, Removed: not null }
            ? Results.Ok(result) : Results.StatusCode(503);
    }

    private sealed record RolePreview(string Mode, Guid? OperationId, string[]? Added, string[]? Removed);

    public async Task<IResult> ConfirmRolesAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var input = await ReadAsync<JsonElement>(context.Request, context.RequestAborted);
        if (input.ValueKind != JsonValueKind.Object || input.EnumerateObject().Count() != 1 ||
            !input.TryGetProperty("operationId", out var id) || id.ValueKind != JsonValueKind.String ||
            !id.TryGetGuid(out var operationId) || operationId == Guid.Empty) return Results.BadRequest();
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding) return Results.StatusCode(current.Status);
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath + "/roles/confirm", identity,
            new { operationId, ShellSession = binding.Session });
        return response.StatusCode == HttpStatusCode.OK
            ? Results.Ok(new { auditReference = operationId }) : BackendStatus(response);
    }

    private const string CloudAdd = "admin.cloud.self-add";
    private const string CloudRemove = "admin.cloud.self-remove";

    public async Task<IResult> PrepareCloudRoleAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!settings.CloudRoleOnly || !await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding) return Results.StatusCode(current.Status);
        var command = await ReadAsync<JsonElement>(context.Request, context.RequestAborted);
        if (command.ValueKind != JsonValueKind.Object || command.EnumerateObject().Count() != 1 ||
            !command.TryGetProperty("enabled", out var enabled) ||
            enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return Results.BadRequest();
        return await BeginAsync(context, identity, binding, enabled.GetBoolean() ? CloudAdd : CloudRemove,
            binding.Subject, null);
    }

    public async Task<IResult> PrepareGrantAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!await ValidPostAsync(context, csrf))
        {
            if (settings.SingleAdminMigration) logger.LogWarning("Single admin preparation rejected at request validation");
            return Results.StatusCode(403);
        }
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding)
        {
            if (settings.SingleAdminMigration) logger.LogWarning("Single admin preparation rejected at shell binding");
            return Results.StatusCode(current.Status);
        }
        if (settings.SingleAdminMigration)
        {
            var command = await ReadAsync<JsonElement>(context.Request, context.RequestAborted);
            if (!settings.GrantMigrationOnly || command.ValueKind != JsonValueKind.Object ||
                command.EnumerateObject().Count() != 1 || !command.TryGetProperty("migrateOwn", out var own) ||
                own.ValueKind != JsonValueKind.True) return Results.BadRequest();
            return await BeginAsync(context, identity, binding, MigrateOwn, binding.Subject, null);
        }
        var input = await ReadAsync<GrantRequest>(context.Request, context.RequestAborted);
        if (input?.TargetId is not { } target || !ValidTarget(target) || target == binding.Subject ||
            input.Change is not { ExpectedVersion: >= 0,
                ApplicationKey: PandaAuthAdminApi.AccountAdminApplication or PandaAuthAdminApi.IdentityAdminApplication or
                    PandaAuthAdminApi.CloudConsoleApplication or PandaAuthAdminApi.PandaMadeAdminApplication })
            return Results.BadRequest();
        if (settings.GrantMigrationOnly && (input.Change.ApplicationKey is PandaAuthAdminApi.CloudConsoleApplication or
            PandaAuthAdminApi.PandaMadeAdminApplication ||
            input.Change is not { Enabled: true, ExpectedVersion: 0 }))
            return Results.StatusCode(403);
        return await BeginAsync(context, identity, binding, SetGrant, target, null, input.Change);
    }

    public async Task<IResult> PrepareRotationAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding) return Results.StatusCode(current.Status);
        var input = await ReadAsync<RotationRequest>(context.Request, context.RequestAborted);
        if (input?.TargetId is not { Length: > 0 and <= 450 } target || target.Trim() != target || target.Any(char.IsControl))
            return Results.BadRequest();
        return await BeginAsync(context, identity, binding, RotateSecret, target, null);
    }

    private async Task<IResult> BeginAsync(HttpContext context, AuthenticateResult identity, ShellBinding binding,
        string operation, string target, string[]? roles, AdminApplicationChange? change = null)
    {
        var state = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath, identity,
            new { Operation = operation, TargetId = target, Roles = roles, Change = change, ShellSession = binding.Session, ReturnState = state });
        if (response.StatusCode != HttpStatusCode.OK)
        {
            if (operation == MigrateOwn)
                logger.LogWarning("Single admin preparation rejected by issuer with status {Status}", (int)response.StatusCode);
            return BackendStatus(response);
        }
        var prepared = await ReadAsync<Prepared>(response.Content, context.RequestAborted);
        if (prepared?.Ticket is not { Length: > 0 and <= 16384 } ticket || !ticket.All(IsUrlCharacter))
            return Results.StatusCode(503);

        if (operation is MigrateOwn or CloudAdd or CloudRemove && prepared.ActionId == Guid.Empty)
            return Results.StatusCode(503);
        pending.Set(PendingKey(binding.Session), new Pending(state, ticket, operation, target, roles, change, prepared.ActionId),
            TimeSpan.FromMinutes(5));
        var origin = settings.GrantsOnly || settings.CloudRoleOnly ? settings.PublicOrigin : settings.Issuer;
        var location = new Uri(origin, "/account/security/admin-action#ticket=" + ticket);
        return Results.Ok(new { location = location.AbsoluteUri });
    }

    public async Task<IResult> CompleteAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        if (!await ValidPostAsync(context, csrf)) return Results.StatusCode(403);
        var current = await ActiveAsync(context, identity);
        if (current.Binding is not { } binding) return Results.StatusCode(current.Status);
        var input = await ReadAsync<ConfirmationReturn>(context.Request, context.RequestAborted);
        if (input?.State is not { Length: 43 } state || input.Confirmation == Guid.Empty)
            return Results.BadRequest();
        if (!pending.TryGetValue<Pending>(PendingKey(binding.Session), out var prepared)
            || prepared is null || prepared.State != state)
            return Results.Conflict();

        var cloud = prepared.Operation is CloudAdd or CloudRemove;
        if (settings.CloudRoleOnly != cloud || cloud && prepared.TargetId != binding.Subject) return Results.StatusCode(403);
        if (settings.GrantsOnly != (prepared.Operation is SetGrant or MigrateOwn) ||
            settings.SingleAdminMigration != (prepared.Operation == MigrateOwn) ||
            prepared.Operation == MigrateOwn && prepared.TargetId != binding.Subject) return Results.StatusCode(403);
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath + "/redeem", identity,
            new { prepared.Ticket, input.Confirmation, ShellSession = binding.Session });
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var redeemed = await ReadAsync<Redeemed>(response.Content, context.RequestAborted);
        if (redeemed is null || redeemed.ActionId == Guid.Empty || redeemed.Operation != prepared.Operation
            || redeemed.TargetId != prepared.TargetId)
            return Results.StatusCode(503);

        // The issuer has committed. A later logout cannot undo that result. Return only
        // the original action reference, never a new credential or a follow-up write.
        if (prepared.Operation == MigrateOwn)
        {
            if (!redeemed.Migrated || redeemed.ActionId != prepared.ActionId || redeemed.GrantId != Guid.Empty ||
                redeemed.Change is not null || redeemed.Roles is not null || redeemed.Rotation is not null ||
                redeemed.CloudRoleChanged) return Results.StatusCode(503);
            return Results.Ok(new { auditReference = redeemed.ActionId, grantChanged = true });
        }

        // This operation has already committed and revoked the caller. Return only its receipt.
        // There is no follow-up write, credential or new authorization in this branch.
        if (cloud)
        {
            if (!redeemed.CloudRoleChanged || redeemed.ActionId != prepared.ActionId ||
                redeemed.GrantId != Guid.Empty || redeemed.Roles is not null ||
                redeemed.Change is not null || redeemed.Rotation is not null || redeemed.Migrated)
                return Results.StatusCode(503);
            return Results.Ok(new { auditReference = redeemed.ActionId, cloudRoleChanged = true });
        }

        var confirmed = await ActiveAsync(context, identity);
        if (confirmed.Binding is null) return Results.StatusCode(confirmed.Status);
        if (confirmed.Binding != binding) return Results.StatusCode(403);
        if (prepared.Operation == SetGrant)
        {
            if (redeemed.GrantId == Guid.Empty || prepared.Change is null || redeemed.Change != prepared.Change)
                return Results.StatusCode(503);
            using var changed = await SendAsync(context, HttpMethod.Put,
                PandaAuthAdminApi.UserApplicationGrants(prepared.TargetId), identity, prepared.Change, redeemed.GrantId);
            return changed.StatusCode == HttpStatusCode.OK
                ? Results.Ok(new { auditReference = redeemed.ActionId, grantChanged = true }) : BackendStatus(changed);
        }
        if (prepared.Operation == RotateSecret) return await RotateAsync(context, identity, binding, prepared, redeemed);
        if (redeemed.GrantId == Guid.Empty || redeemed.Roles is null || prepared.Roles is null
            || !redeemed.Roles.SequenceEqual(prepared.Roles, StringComparer.Ordinal)) return Results.StatusCode(503);
        using var applied = await SendAsync(context, HttpMethod.Put, "/admin-api/users/" + prepared.TargetId + "/roles",
            identity, new { prepared.Roles }, redeemed.GrantId);
        return applied.StatusCode == HttpStatusCode.OK ? Results.Ok(new { auditReference = redeemed.ActionId }) : BackendStatus(applied);
    }

    private async Task<IResult> RotateAsync(HttpContext context, AuthenticateResult identity, ShellBinding binding,
        Pending prepared, Redeemed redeemed)
    {
        if (redeemed.Rotation is not { Length: > 0 and <= 1024 } rotation) return Results.StatusCode(503);
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath + "/rotate", identity,
            new { prepared.Ticket, Rotation = rotation, ShellSession = binding.Session });
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var reply = await ReadAsync<RotationReply>(response.Content, context.RequestAborted);
        var prefix = new Uri(settings.Issuer, "/account/security/admin-action/rotation").AbsoluteUri + "#result=";
        if (reply?.Location is not { } location || !location.StartsWith(prefix, StringComparison.Ordinal)
            || location[prefix.Length..] is not { Length: > 0 and <= 16384 } result || !result.All(IsUrlCharacter))
            return Results.StatusCode(503);
        return Results.Ok(new { auditReference = redeemed.ActionId, location });
    }

    private async Task<ShellLookup> ActiveAsync(HttpContext context, AuthenticateResult identity)
    {
        if (!identity.Succeeded || string.IsNullOrEmpty(identity.Properties?.GetTokenValue("access_token")))
            return new(401);
        var current = await shell.ReadAsync(context);
        return current.Binding is null || AccountShell.Matches(identity.Properties, identity.Principal, current.Binding)
            ? current : new(403);
    }

    private async Task<bool> ValidPostAsync(HttpContext context, IAntiforgery csrf) =>
        context.Request.Headers.Origin.Count == 1
        && context.Request.Headers.Origin[0] == settings.PublicOrigin.GetLeftPart(UriPartial.Authority)
        && context.Request.HasJsonContentType() && await csrf.IsRequestValidAsync(context);

    private async Task<HttpResponseMessage> SendAsync(HttpContext context, HttpMethod method, string path,
        AuthenticateResult identity, object? body = null, Guid? grant = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null) request.Content = JsonContent.Create(body);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", identity.Properties!.GetTokenValue("access_token"));
        if (grant is { } grantId) request.Headers.Add("X-Panda-Mfa-Grant", grantId.ToString("N"));
        else if (method == HttpMethod.Post || path == PreparePath + "/cloud-role") request.Headers.Add("X-Panda-Identity-Workspace", settings.ActionChannelSecret!);
        try
        {
            using var client = clients.CreateClient("auth-admin");
            return await client.SendAsync(request, context.RequestAborted);
        }
        catch (HttpRequestException) { return new(HttpStatusCode.ServiceUnavailable); }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        { return new(HttpStatusCode.ServiceUnavailable); }
    }

    private static async Task<T?> ReadAsync<T>(HttpContent content, CancellationToken ct)
    {
        try { return await content.ReadFromJsonAsync<T>(ct); }
        catch (JsonException) { return default; }
        catch (NotSupportedException) { return default; }
    }

    private static async Task<T?> ReadAsync<T>(HttpRequest request, CancellationToken ct)
    {
        try { return await request.ReadFromJsonAsync<T>(ct); }
        catch (JsonException) { return default; }
    }

    private static IResult BackendStatus(HttpResponseMessage response) => Results.StatusCode((int)response.StatusCode switch
    {
        400 or 401 or 403 or 404 or 409 or 429 => (int)response.StatusCode,
        _ => 503,
    });

    private static bool IsUrlCharacter(char value) => char.IsAsciiLetterOrDigit(value) || value is '-' or '_';
    internal static (Type, string) PendingKey(string instance) => (typeof(HostedIdentityActions), instance);
    private static bool ValidTarget(string target) => target.Length is > 0 and <= 450 && target.All(IsUrlCharacter);
    private sealed record CloudStatus(bool? Enabled);
    private sealed record RoleDetail(string Id, string[] Roles);
    private sealed record RoleChange(string TargetId, string[] Roles, bool DeferHosted = false);
    private sealed record RotationRequest(string TargetId);
    private sealed record RotationReply(string Location);
    private sealed record GrantRequest(string TargetId, AdminApplicationChange Change);
    private sealed record Pending(string State, string Ticket, string Operation, string TargetId, string[]? Roles, AdminApplicationChange? Change, Guid ActionId);
    private sealed record Prepared(string Ticket, Guid ActionId);
    private sealed record ConfirmationReturn(string State, Guid Confirmation);
    private sealed record Redeemed(Guid GrantId, Guid ActionId, string Operation, string TargetId, string[]? Roles, string? Rotation, AdminApplicationChange? Change, bool Migrated = false, bool CloudRoleChanged = false);
}
