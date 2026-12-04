using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.ApplicationAccess;

internal sealed class TenantApplicationAdminQualificationUnavailableException : Exception;

internal sealed class OasisTenantApplicationAdminQualificationClient(HttpClient http, IOptions<AuthOptions> options)
    : ITenantApplicationAdminQualification
{
    private const string Scope = "oasis.admin.qualification.read";

    public async Task<Guid?> GetQualificationAsync(string instanceKey, string subject, CancellationToken ct)
    {
        var auth = options.Value;
        var registration = auth.TenantApplicationAdmin.Qualification;
        if (registration.InstanceKey != instanceKey
            || !auth.TenantApplicationAdmin.Applications.Keys.Contains(instanceKey, StringComparer.Ordinal)
            || DedicatedTenantScope.Resolve(auth, auth.TenantApplicationAdmin.DedicatedTenant) is not { } tenant
            || !Uri.TryCreate(registration.Origin, UriKind.Absolute, out var origin)
            || origin.Scheme != Uri.UriSchemeHttps || !origin.IsDefaultPort || origin.AbsolutePath != "/"
            || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0
            || (TenantCanonicalHost.TryParse(origin.Host, out var originTenant, out var product, out _)
                && (originTenant != tenant || product != TenantProduct.PandaOasis))
            || string.IsNullOrWhiteSpace(registration.ClientId) || string.IsNullOrWhiteSpace(registration.ClientSecret))
            throw new TenantApplicationAdminQualificationUnavailableException();

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        try
        {
            using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(auth.Issuer), PandaAuthEndpoints.Token));
            tokenRequest.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = registration.ClientId,
                ["client_secret"] = registration.ClientSecret,
                ["scope"] = Scope,
            });
            using var tokenResponse = await http.SendAsync(tokenRequest, HttpCompletionOption.ResponseHeadersRead, token);
            using var credentials = await ReadJsonAsync(tokenResponse, token);
            if (!credentials.RootElement.TryGetProperty("access_token", out var bearer) || bearer.ValueKind != JsonValueKind.String
                || !credentials.RootElement.TryGetProperty("token_type", out var type) || type.ValueKind != JsonValueKind.String
                || !string.Equals(type.GetString(), "Bearer", StringComparison.OrdinalIgnoreCase)
                || bearer.GetString() is not { Length: > 0 and <= 8192 } value || value.Any(c => c <= 32 || c >= 127))
                throw new TenantApplicationAdminQualificationUnavailableException();

            using var qualification = new HttpRequestMessage(HttpMethod.Post, new Uri(origin,
                $"/internal/tenant-application-admin/v1/apps/{Uri.EscapeDataString(instanceKey)}/qualification"));
            qualification.Headers.Authorization = new AuthenticationHeaderValue("Bearer", value);
            qualification.Content = JsonContent.Create(new { subject });
            using var response = await http.SendAsync(qualification, HttpCompletionOption.ResponseHeadersRead, token);
            if (response.Headers.CacheControl?.NoStore != true)
                throw new TenantApplicationAdminQualificationUnavailableException();

            using var payload = await ReadJsonAsync(response, token);
            var fields = payload.RootElement.EnumerateObject();
            if (!fields.MoveNext() || !fields.Current.NameEquals("qualificationId"))
                throw new TenantApplicationAdminQualificationUnavailableException();
            var id = fields.Current.Value;
            if (fields.MoveNext())
                throw new TenantApplicationAdminQualificationUnavailableException();

            if (id.ValueKind == JsonValueKind.Null)
                return null;
            if (id.ValueKind != JsonValueKind.String || !id.TryGetGuid(out var qualificationId) || qualificationId == Guid.Empty)
                throw new TenantApplicationAdminQualificationUnavailableException();
            return qualificationId;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TenantApplicationAdminQualificationUnavailableException();
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException or JsonException)
        {
            throw new TenantApplicationAdminQualificationUnavailableException();
        }
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json")
            throw new TenantApplicationAdminQualificationUnavailableException();

        await response.Content.LoadIntoBufferAsync(16384, ct);
        var payload = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct),
            new JsonDocumentOptions { MaxDepth = 4 }, ct);
        if (payload.RootElement.ValueKind == JsonValueKind.Object)
            return payload;
        payload.Dispose();
        throw new TenantApplicationAdminQualificationUnavailableException();
    }
}
