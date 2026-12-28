extern alias AccountFixtures;

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;
using ProofClient = AccountFixtures::PandaAccount.Server.Tests.SalesProofJoint;

namespace PandaAuth.Tests;

public sealed partial class OrganizationProtocolJointTests
{
    // The machine client, issuer and account holder all use the same in-memory protocol host.
    // Only offer persistence and Registry membership reads are simulated.
    private sealed class SalesAnswer(bool accept)
    {
        internal const string ClientId = "fixture-sales-proof";
        private const string Root = "/v1/registry/self/sales/";
        private static readonly string DetailPath = $"/v1/registry/self/organizations/{Organization:D}";
        private readonly string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(48));
        private TestServer server = null!;
        private string? session;
        internal readonly Guid Operation = Guid.NewGuid();
        internal bool Manager = true;
        internal int Attempts;
        internal int ReceiptReads;
        internal string? Phase;

        internal async Task Register(IServiceProvider services, TestServer host)
        {
            server = host;
            await services.GetRequiredService<IOpenIddictScopeManager>().CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = HostedOperationProofApi.ServiceScope, Resources = { HostedOperationProofApi.ServiceAudience }
            });
            await services.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = ClientId, ClientSecret = secret, ClientType = ClientTypes.Confidential,
                Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials,
                    Permissions.Prefixes.Scope + HostedOperationProofApi.ServiceScope }
            });
        }

        internal bool Handles(Uri uri) =>
            uri.AbsolutePath.StartsWith(Root, StringComparison.Ordinal) || uri.AbsolutePath == DetailPath;

        internal async Task<string> Redeem(string state, Guid proof, string subject, CancellationToken ct)
        {
            using var handler = server.CreateHandler();
            return await ProofClient.RedeemAsync(Organization, Operation, accept, state, proof, subject,
                session!, ClientId, secret, handler, ct);
        }

        internal async Task<HttpResponseMessage> Respond(HttpRequestMessage request, string subject, CancellationToken ct)
        {
            var path = request.RequestUri!.PathAndQuery;
            var expected = $"{Root}{Organization:D}/{Operation:D}";
            Assert.False(request.Headers.Contains("X-Account-Mfa-At"));
            if (request.Method == HttpMethod.Post)
            {
                Assert.Equal(expected, path);
                Attempts++;
                var body = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
                Assert.Equal(4, body.EnumerateObject().Count());
                Assert.Equal(accept, body.GetProperty("accept").GetBoolean());
                session = body.GetProperty("sessionId").GetString();
                Assert.True(Guid.TryParseExact(session, "N", out _));
                var answer = await Redeem(body.GetProperty("state").GetString()!, body.GetProperty("proofId").GetGuid(), subject, ct);
                Assert.Equal("Verified", answer);
                Phase = accept ? "confirmed" : "declined";
                throw new HttpRequestException("Sales decision reply lost.");
            }

            Assert.Equal(HttpMethod.Get, request.Method);
            static HttpResponseMessage Json(object value) => new() { Content = JsonContent.Create(value) };
            if (path == Root + "offers") return Json(new
            {
                items = Phase is null ? new object[] { new
                {
                    orgId = Organization, organizationName = "Fixture", operationId = Operation, action = "open",
                    expiresAt = DateTimeOffset.UtcNow.AddHours(1), validUntil = DateTimeOffset.UtcNow.AddMonths(1)
                } } : Array.Empty<object>()
            });
            if (path == DetailPath)
                return Manager
                    ? Json(new { orgId = Organization, name = "Fixture", state = "active", revision = 1, role = "owner" })
                    : new HttpResponseMessage(HttpStatusCode.NotFound);
            Assert.Equal(expected + "/receipt", path);
            if (Phase is null) return new HttpResponseMessage(HttpStatusCode.NotFound);
            if (++ReceiptReads == 1) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            return Json(new { operationId = Operation, phase = Phase });
        }
    }

    private sealed partial class PersonalBrowser
    {
        private const string Offers = "/me/api/sales-administrator-offers";

        private async Task<JsonElement> SalesReceipt(Guid operation, bool accept)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Offers + "/receipt");
            request.Headers.Add("X-Expected-Subject", subject);
            request.Headers.Add("X-Sales-Decision", accept ? "accept" : "decline");
            request.Headers.Add("X-Sales-Organization-Id", Organization.ToString("D"));
            request.Headers.Add("X-Sales-Operation-Id", operation.ToString("D"));
            using var response = await me.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(operation, result.GetProperty("operationId").GetGuid());
            Assert.Equal(accept ? "confirmed" : "declined", result.GetProperty("phase").GetString());
            return result;
        }

        internal async Task Decide(Scenario scenario, SalesAnswer registry, bool accept)
        {
            await Enter(scenario.Login, canManage: true);
            using var request = new HttpRequestMessage(HttpMethod.Get, Offers);
            request.Headers.Add("X-Expected-Subject", subject);
            using var list = await me.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
            var offer = Assert.Single((await list.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("items").EnumerateArray());
            var operationId = offer.GetProperty("operationId").GetGuid();
            var organizationId = offer.GetProperty("orgId").GetGuid();
            Assert.Equal(Organization, organizationId);
            Assert.Equal(registry.Operation, operationId);
            var (ticket, state) = await Launch();

            // Mirror Web's salesOperation() input, independently of the Registry intent implementation.
            var intent = string.Join('\n', "account.sales-administrator.v1", organizationId.ToString("D"),
                operationId.ToString("D"), accept ? "accept" : "decline", state);
            scenario.Clock.Now = scenario.Clock.Now.AddSeconds(30);
            var proofId = await Confirm(ticket,
                new(state, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(intent)))), scenario.Login);
            var decision = new { organizationId, operationId, accept, state };
            using var sent = await PostPersonal("sales-administrator-decision", new { decision, proofId });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, sent.StatusCode);
            Assert.True(sent.Headers.Contains("X-Panda-Security-Handoff-Cleared"));
            Assert.Equal(accept ? "confirmed" : "declined", registry.Phase);
            Assert.Equal(1, registry.ReceiptReads);
            var receipt = await SalesReceipt(operationId, accept);
            Assert.Equal(accept, receipt.GetProperty("canManageOrganization").GetBoolean());
            Assert.Equal("Rejected", await registry.Redeem(state, proofId, subject, CancellationToken.None));

            if (accept)
            {
                var center = await scenario.First.Enter();
                using var detail = await scenario.First.Send(Detail, center);
                Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
                registry.Manager = false;
                scenario.Registry.Withdrawn = true;
                var prior = await SalesReceipt(operationId, accept);
                Assert.False(prior.GetProperty("canManageOrganization").GetBoolean());
                using var denied = await scenario.First.Send(Detail, center);
                Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
            }
            Assert.Equal(1, registry.Attempts);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Sales_answer_uses_the_service_channel_and_recovers_the_same_operation(bool accept)
    {
        var registry = new SalesAnswer(accept);
        return WithHosts(s => s.Personal.Decide(s, registry, accept), sales: registry);
    }
}
