using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Caching.Memory;

namespace PandaAuth.IdentityWorkspace;

internal sealed class HostedRoleChanges(WorkspaceSettings settings, AccountShell shell,
    IMemoryCache pending, IHttpClientFactory clients)
{
    private const string Operation = "admin.users.update-roles";
    private const string PreparePath = "/admin-api/hosted-actions";

    public async Task<IResult> CsrfAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
    {
        var binding = await ActiveAsync(context, identity);
        return binding.Binding is null ? Results.StatusCode(binding.Status)
            : Results.Ok(new { csrf = csrf.GetAndStoreTokens(context).RequestToken });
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

    public async Task<IResult> PrepareAsync(HttpContext context, AuthenticateResult identity, IAntiforgery csrf)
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
        var state = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        using var response = await SendAsync(context, HttpMethod.Post, PreparePath, identity,
            new { Operation, TargetId = target, Roles = ordered, ShellSession = binding.Session, ReturnState = state });
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var prepared = await ReadAsync<Prepared>(response.Content, context.RequestAborted);
        if (prepared?.Ticket is not { Length: > 0 and <= 16384 } ticket || !ticket.All(IsUrlCharacter))
            return Results.StatusCode(503);

        pending.Set(PendingKey(binding.Session), new Pending(state, ticket, target, ordered),
            TimeSpan.FromMinutes(5));
        var location = new Uri(settings.Issuer, "/account/security/admin-action#ticket=" + ticket);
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

        using var response = await SendAsync(context, HttpMethod.Post, PreparePath + "/redeem", identity,
            new { prepared.Ticket, input.Confirmation, ShellSession = binding.Session });
        if (response.StatusCode != HttpStatusCode.OK) return BackendStatus(response);
        var redeemed = await ReadAsync<Redeemed>(response.Content, context.RequestAborted);
        if (redeemed is not { GrantId: var grant, ActionId: var audit } || grant == Guid.Empty || audit == Guid.Empty
            || redeemed.Operation != Operation || redeemed.TargetId != prepared.TargetId
            || redeemed.Roles is null || !redeemed.Roles.SequenceEqual(prepared.Roles, StringComparer.Ordinal))
            return Results.StatusCode(503);

        var confirmed = await ActiveAsync(context, identity);
        if (confirmed.Binding is null) return Results.StatusCode(confirmed.Status);
        using var applied = await SendAsync(context, HttpMethod.Put, "/admin-api/users/" + prepared.TargetId + "/roles",
            identity, new { prepared.Roles }, grant);
        return applied.StatusCode == HttpStatusCode.OK ? Results.Ok(new { auditReference = audit }) : BackendStatus(applied);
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
        else if (method == HttpMethod.Post) request.Headers.Add("X-Panda-Identity-Workspace", settings.ActionChannelSecret!);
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
    internal static (Type, string) PendingKey(string instance) => (typeof(HostedRoleChanges), instance);
    private static bool ValidTarget(string target) => target.Length is > 0 and <= 450 && target.All(IsUrlCharacter);
    private sealed record RoleDetail(string Id, string[] Roles);
    private sealed record RoleChange(string TargetId, string[] Roles);
    private sealed record Pending(string State, string Ticket, string TargetId, string[] Roles);
    private sealed record Prepared(string Ticket);
    private sealed record ConfirmationReturn(string State, Guid Confirmation);
    private sealed record Redeemed(Guid GrantId, Guid ActionId, string Operation, string TargetId, string[] Roles);
}
