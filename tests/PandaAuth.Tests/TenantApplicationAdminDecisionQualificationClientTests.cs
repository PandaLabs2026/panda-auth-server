using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.ApplicationAccess;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminDecisionQualificationClientTests
{
    private const string Instance = "t9876-oasis";
    private const string Issuer = "https://t9876-auth.pandacloud.cc/";
    private const string Origin = "https://t9876-oasis.pandacloud.cc/";
    private static readonly Guid Qualification = Guid.Parse("8d3f6ba7-c450-4088-8645-24f6ed0a2832");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Uses_registered_origins_and_sends_subject_only_in_request_body(bool eligible)
    {
        using var handler = new Remote(eligible ? $$"""{"qualificationId":"{{Qualification}}"}""" : """{"qualificationId":null}""");
        using var http = new HttpClient(handler);
        var qualification = await new OasisTenantApplicationAdminQualificationClient(http, Options.Create(Settings()))
            .GetQualificationAsync(Instance, "example-account", default);
        Assert.Equal<Guid?>(eligible ? Qualification : null, qualification);
        Assert.Equal(2, handler.Calls);
    }

    [Theory]
    [InlineData("""{"qualificationId":null,"qualificationId":null}""")]
    [InlineData("""{"unexpected":null}""")]
    [InlineData("""{"qualificationId":"00000000-0000-0000-0000-000000000000"}""")]
    [InlineData("missing-no-store")]
    [InlineData("timeout")]
    public async Task Unavailable_or_invalid_response_cannot_qualify_any_account(string response)
    {
        using var http = new HttpClient(new Remote(response));
        await Assert.ThrowsAsync<TenantApplicationAdminQualificationUnavailableException>(
            () => new OasisTenantApplicationAdminQualificationClient(http, Options.Create(Settings()))
                .GetQualificationAsync(Instance, "example-account", default));
    }

    [Fact]
    public async Task Another_tenant_origin_is_rejected_before_sending_any_credentials()
    {
        using var handler = new Remote("""{"qualificationId":null}""");
        using var http = new HttpClient(handler);
        var settings = Settings();
        settings.TenantApplicationAdmin.Qualification.Origin = "https://t9875-oasis.pandacloud.cc/";
        await Assert.ThrowsAsync<TenantApplicationAdminQualificationUnavailableException>(
            () => new OasisTenantApplicationAdminQualificationClient(http, Options.Create(settings))
                .GetQualificationAsync(Instance, "example-account", default));
        Assert.Equal(0, handler.Calls);
    }

    private static AuthOptions Settings() => new()
    {
        Issuer = Issuer,
        TenantApplicationAdmin = new()
        {
            DedicatedTenant = "t9876",
            Applications = { [Instance] = "Oasis" },
            Qualification = new()
            {
                InstanceKey = Instance, Origin = Origin, ClientId = "controlled-reader", ClientSecret = "synthetic-test-secret",
            },
        },
    };

    private sealed class Remote(string response) : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal(HttpMethod.Post, request.Method);
            if (Calls == 1)
            {
                Assert.Equal(Issuer + "connect/token", request.RequestUri?.AbsoluteUri);
                Assert.Contains("scope=oasis.admin.qualification.read", await request.Content!.ReadAsStringAsync(ct));
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { access_token = "fixture-bearer", token_type = "Bearer" }) };
            }

            Assert.Equal(Origin + "internal/tenant-application-admin/v1/apps/t9876-oasis/qualification", request.RequestUri?.AbsoluteUri);
            Assert.Equal("fixture-bearer", request.Headers.Authorization?.Parameter);
            Assert.Equal("""{"subject":"example-account"}""", await request.Content!.ReadAsStringAsync(ct));
            if (response == "timeout")
                throw new TaskCanceledException();
            var result = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(response, System.Text.Encoding.UTF8, "application/json"),
            };
            if (response != "missing-no-store")
                result.Headers.CacheControl = new() { NoStore = true };
            return result;
        }
    }
}
