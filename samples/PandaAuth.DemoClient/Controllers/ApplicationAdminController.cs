using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.DemoClient.Controllers;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class ApplicationAdminController(IHttpClientFactory clients) : Controller
{
    [HttpGet("~/admin/")]
    public IActionResult Index([FromServices] IServiceProvider services)
    {
        var application = services.GetService<SampleApplication>();
        if (application is null) return NotFound();
        if (User.Identity?.IsAuthenticated != true)
            return Challenge(new AuthenticationProperties { RedirectUri = "/admin/" });
        ViewData["ApplicationName"] = application.DisplayName;
        ViewData["ApplicationAuthorizationUrl"] = application.AuthorizationPage.AbsoluteUri;
        return View();
    }

    [Authorize]
    [HttpPost("~/admin/operation")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Operation([FromServices] IServiceProvider services, CancellationToken cancellationToken)
    {
        var application = services.GetService<SampleApplication>();
        var subject = User.FindFirst(Claims.Subject)?.Value;
        var accessToken = await HttpContext.GetTokenAsync("access_token");
        if (application is null) return NotFound();
        if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(accessToken)) return StatusCode(403);

        try
        {
            using var client = clients.CreateClient(SampleApplication.IntrospectionClient);
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = application.Audience,
                ["client_secret"] = application.IntrospectionSecret,
                ["token"] = accessToken,
                ["token_type_hint"] = TokenTypeHints.AccessToken,
            });
            using var response = await client.PostAsync(PandaAuthEndpoints.Introspection, form, cancellationToken);
            if (!response.IsSuccessStatusCode) return StatusCode(503);
            await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var result = await JsonDocument.ParseAsync(body, cancellationToken: cancellationToken);
            var payload = result.RootElement;
            if (payload.ValueKind != JsonValueKind.Object || !payload.TryGetProperty("active", out var active)
                || active.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                return StatusCode(503);
            if (active.ValueKind != JsonValueKind.True
                || ReadString(payload, "iss") != application.Issuer.AbsoluteUri
                || ReadString(payload, "sub") != subject
                || !HasValue(payload, "aud", application.Audience)
                || ReadString(payload, "scope")?.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Contains(application.Scope, StringComparer.Ordinal) != true
                || !HasValue(payload, PandaAuthClaims.ApplicationRole, application.Key + "/" + application.Role))
                return StatusCode(403);

            // Replace this demonstration response with the checked business operation.
            return Content(application.DisplayName + " · 管理操作已通过授权");
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or JsonException)
        {
            return StatusCode(503);
        }
    }

    private static string? ReadString(JsonElement payload, string claim) =>
        payload.TryGetProperty(claim, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool HasValue(JsonElement payload, string claim, string expected) =>
        payload.TryGetProperty(claim, out var value) && (value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() == expected,
            JsonValueKind.Array => value.EnumerateArray().Any(item => item.ValueKind == JsonValueKind.String && item.GetString() == expected),
            _ => false,
        });
}
