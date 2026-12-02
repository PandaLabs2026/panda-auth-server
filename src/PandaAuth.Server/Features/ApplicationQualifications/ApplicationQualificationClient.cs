using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.ApplicationQualifications;

internal sealed class ApplicationQualificationClient(HttpClient http, ApplicationQualificationRegistry registry)
{
    internal ApplicationQualificationBinding? ForRole(string application, string role) => registry.ForRole(application, role);
    internal string Fingerprint(ApplicationQualificationBinding binding) => registry.Fingerprint(binding);
    internal string? Issuer => registry.Issuer?.AbsoluteUri;

    internal enum Status { Available, NotEligible, Unavailable }
    internal sealed record Lookup(Status Status, Guid Id = default);

    internal async Task<Lookup> FindAsync(ApplicationQualificationBinding binding, string subject, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        var operation = deadline.Token;
        try
        {
            using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, new Uri(registry.Issuer!, PandaAuthEndpoints.Token))
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials", ["client_id"] = binding.LookupClientId,
                    ["client_secret"] = binding.LookupClientSecret, ["scope"] = binding.LookupScope,
                }),
            };
            using var tokenResponse = await http.SendAsync(tokenRequest, HttpCompletionOption.ResponseHeadersRead, operation);
            using var token = await ReadJsonAsync(tokenResponse, 12288, operation);
            var claims = token?.RootElement;
            if (claims is not { ValueKind: JsonValueKind.Object } payload
                || Text(payload, "access_token") is not { Length: > 0 and <= 8192 } accessToken
                || accessToken.Any(c => c is <= ' ' or >= '\u007f')
                || !string.Equals(Text(payload, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase)
                || !payload.TryGetProperty("expires_in", out var expires) || !expires.TryGetInt64(out var lifetime) || lifetime <= 0
                || (payload.TryGetProperty("scope", out _) && Text(payload, "scope") != binding.LookupScope))
                return new(Status.Unavailable);

            var endpoint = new Uri(new Uri(binding.QualificationOrigin), PandaAuthApplicationQualificationApi.Qualification(binding.InstanceKey));
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = JsonContent.Create(new { subject }) };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, operation);
            using var document = await ReadJsonAsync(response, 1024, operation);
            operation.ThrowIfCancellationRequested();
            if (document?.RootElement is not { ValueKind: JsonValueKind.Object } result
                || result.EnumerateObject().Count() != 1 || !result.TryGetProperty("qualificationId", out var id))
                return new(Status.Unavailable);
            if (id.ValueKind == JsonValueKind.Null) return new(Status.NotEligible);
            return id.ValueKind == JsonValueKind.String && id.TryGetGuid(out var guid) && guid != Guid.Empty
                ? new(Status.Available, guid) : new(Status.Unavailable);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(Status.Unavailable);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            return new(Status.Unavailable);
        }
    }

    private static async Task<JsonDocument?> ReadJsonAsync(HttpResponseMessage response, int limit, CancellationToken ct)
    {
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true
            || response.Content.Headers.ContentEncoding.Count != 0 || response.Content.Headers.ContentLength > limit
            || !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
            return null;
        await using var body = await response.Content.ReadAsStreamAsync(ct);
        var data = new byte[limit + 1];
        var length = await body.ReadAtLeastAsync(data, data.Length, false, ct);
        return length > limit ? null : JsonDocument.Parse(data.AsMemory(0, length), new JsonDocumentOptions { MaxDepth = 3 });
    }

    private static string? Text(JsonElement value, string name)
        => value.TryGetProperty(name, out var text) && text.ValueKind == JsonValueKind.String ? text.GetString() : null;
}
