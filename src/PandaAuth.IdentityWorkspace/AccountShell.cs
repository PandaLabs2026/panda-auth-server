using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;

namespace PandaAuth.IdentityWorkspace;

internal sealed class AccountShell(IHttpClientFactory clients, WorkspaceSettings settings)
{
    private const string ShellCookie = "__Host-PandaAccountAdmin";
    internal const string SessionProperty = "account.shell.session";
    internal const string SubjectProperty = "account.shell.subject";

    internal static bool Matches(AuthenticationProperties? state, ClaimsPrincipal? principal, ShellBinding? shell) =>
        shell is not null && shell.Session == state?.GetString(SessionProperty)
        && shell.Subject == state.GetString(SubjectProperty) && shell.Subject == principal?.FindFirstValue("sub");

    internal static bool SameActorNewLogin(AuthenticationProperties? state, ClaimsPrincipal? principal, ShellBinding shell) =>
        state?.GetString(SessionProperty) is { Length: 64 } previous && previous.All(char.IsAsciiHexDigitUpper)
        && previous != shell.Session && shell.Subject == state.GetString(SubjectProperty)
        && principal?.FindAll("sub").Select(c => c.Value).ToArray() is [var subject] && subject == shell.Subject;

    internal static async Task DiscardMismatchedTicketAsync(HttpContext context, string scheme, ShellBinding binding)
    {
        // A callback carrying the old handle would renew a fixed-lifetime ticket instead of storing a new one.
        var ticket = await context.AuthenticateAsync(scheme);
        if (ticket.Succeeded && !Matches(ticket.Properties, ticket.Principal, binding))
            await context.SignOutAsync(scheme);
    }

    public async Task<ShellLookup> ReadAsync(HttpContext context)
    {
        if (context.Request.Cookies[ShellCookie] is not { Length: > 0 and <= 4096 } cookie
            || cookie.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_'))
            return new(StatusCodes.Status401Unauthorized);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/admin/shell-session");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", settings.ShellSecret);
        request.Headers.Add("Cookie", ShellCookie + "=" + cookie);
        try
        {
            using var client = clients.CreateClient("account-shell");
            using var response = await client.SendAsync(request, context.RequestAborted);
            if (response.StatusCode == HttpStatusCode.Forbidden)
                return new(StatusCodes.Status403Forbidden);
            if (response.StatusCode == HttpStatusCode.Unauthorized)
                return new(StatusCodes.Status401Unauthorized);
            if (!response.IsSuccessStatusCode)
                return new(StatusCodes.Status503ServiceUnavailable);
            var binding = await response.Content.ReadFromJsonAsync<ShellBinding>(context.RequestAborted);
            return binding is { Session.Length: 64, Subject.Length: > 0 and <= 450 }
                && binding.Issuer == settings.Issuer.AbsoluteUri && binding.Session.All(char.IsAsciiHexDigitUpper)
                ? new(StatusCodes.Status200OK, binding)
                : new(StatusCodes.Status503ServiceUnavailable);
        }
        catch (HttpRequestException) { return new(StatusCodes.Status503ServiceUnavailable); }
        catch (JsonException) { return new(StatusCodes.Status503ServiceUnavailable); }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        { return new(StatusCodes.Status503ServiceUnavailable); }
    }
}

internal sealed record ShellBinding(string Issuer, string Subject, string Session);
internal sealed record ShellLookup(int Status, ShellBinding? Binding = null);
