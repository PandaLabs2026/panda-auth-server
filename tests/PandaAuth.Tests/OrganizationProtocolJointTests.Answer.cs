using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed partial class OrganizationProtocolJointTests
{
    private static void AddHostedProof(WebApplicationBuilder builder)
    {
        builder.Configuration["Profile:Enabled"] = "true";
        builder.Configuration["Profile:AllowedClients:0"] = Web;
        builder.Configuration["Profile:HostedSecurityClientId"] = Web;
        builder.Configuration["Profile:HostedSecurityReturnUri"] = new Uri(Account, "/me/security").AbsoluteUri;
        builder.Configuration[HostedOperationProof.EnabledKey] = "true";
        builder.Configuration["Profile:HostedOperationServiceProofEnabled"] = "true";
        builder.Configuration["Profile:HostedOperationServiceClientId"] = SalesAnswer.ClientId;
        var services = builder.Services;
        services.AddSingleton<IEmailSender, PublicRegistrationProtocolTests.RegistrationMail>();
        services.AddScoped<MfaChallengeStore>();
        services.AddScoped<MfaOperationGrantService>();
        services.AddSelfProfiles(builder.Configuration);
        // Use the real profile authorization policies without starting scheduled maintenance.
        services.Remove(services.Single(item => item.ImplementationType == typeof(ProfileContactRetention)));
    }

    private static void BindHostedProof(WebApplication app) =>
        app.Use(async (context, next) =>
        {
            if (context.Request.Path.StartsWithSegments(PandaAuthProfileApi.HostedSecurityMfa))
                await context.RequestServices.GetRequiredService<HostedSecurityHandoff>().BindBrowserAsync(context, next);
            else await next(context);
        });

    // The Registry is a transport fixture. It cannot issue, inspect or redeem the hosted proof.
    private sealed class PersonalAnswer(string action)
    {
        private readonly DateTimeOffset expires = DateTimeOffset.UtcNow.AddHours(1);
        private static readonly Guid Invited = Guid.Parse("22050000-0000-0000-0000-000000000022");
        private const string Root = "/v1/registry/";
        private const string Organizations = Root + "self/organizations";
        private bool Leave => action == "leave";
        private bool Accepted => action == "accept" && Written.HasValue;
        internal string Kind => Leave ? "membership" : "owner";
        internal Guid TargetId => Leave ? Organization : Invited;
        internal long Version = 4;
        internal Guid? Written;
        internal int Receipts;
        internal long VerificationTime;

        internal async Task<HttpResponseMessage> Respond(HttpRequestMessage request, string subject, CancellationToken ct)
        {
            var path = request.RequestUri!.PathAndQuery;
            if (request.Method == HttpMethod.Post)
            {
                Assert.Null(Written);
                Assert.Equal(Leave ? $"{Organizations}/{Organization:D}/members" : $"{Root}invitations/{Invited:D}", path);
                Assert.True(long.TryParse(Assert.Single(request.Headers.GetValues("X-Account-Mfa-At")), out var at));
                Assert.Equal(VerificationTime, at);
                var body = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
                Assert.Equal(Leave ? 6 : 3, body.EnumerateObject().Count());
                Assert.Equal(Leave ? 2 : Version, body.GetProperty("revision").GetInt64());
                Assert.Equal(action, body.GetProperty("action").GetString());
                if (Leave)
                {
                    Assert.Equal(subject, body.GetProperty("member").GetString());
                    Assert.Equal(7, body.GetProperty("treeRevision").GetInt64());
                    Assert.Equal(JsonValueKind.Null, body.GetProperty("invitationId").ValueKind);
                }
                Written = body.GetProperty("requestId").GetGuid();
                throw new HttpRequestException("Original reply lost.");
            }
            Assert.Equal(HttpMethod.Get, request.Method);
            static HttpResponseMessage Json(object value) => new() { Content = JsonContent.Create(value) };
            if (path == Root + "invitations")
                return Json(Leave || Written.HasValue ? [] : new object[] {
                    new { orgId = Invited, name = "Invited", revision = Version, expiresAt = expires } });
            if (path == Root + "self/memberships")
            {
                var members = new List<object>();
                if (!Leave || !Written.HasValue) members.Add(new
                {
                    orgId = Organization, name = "Fixture", state = "active", organizationState = "active",
                    revision = 2, treeRevision = 7, version = Leave ? Version : 1, invitationId = (Guid?)null, expiresAt = (DateTimeOffset?)null
                });
                if (Accepted) members.Add(new
                {
                    orgId = Invited, name = "Invited", state = "active", organizationState = "active",
                    revision = Version + 1, treeRevision = 1, version = 1, invitationId = (Guid?)null, expiresAt = (DateTimeOffset?)null
                });
                return Json(members);
            }
            var original = new { orgId = Organization, name = "Fixture", revision = 2, state = "active", role = "admin" };
            var invited = new { orgId = Invited, name = "Invited", revision = Version + 1, state = "active", role = "owner" };
            if (path == Organizations)
            {
                var items = new List<object>();
                if (!Leave) items.Add(original);
                if (Accepted) items.Add(invited);
                return Json(new { items, next = (Guid?)null });
            }
            if (path == $"{Organizations}/{Organization:D}")
                return Leave ? new(HttpStatusCode.NotFound) : Json(original);
            if (path == $"{Organizations}/{Invited:D}")
                return Accepted ? Json(invited) : new(HttpStatusCode.NotFound);
            Assert.NotNull(Written);
            Assert.Equal($"{Organizations}/{TargetId:D}/receipts/{Kind}/{Written:D}/{Version}", path);
            Receipts++;
            return Leave
                ? Json(new { orgId = Organization, requestId = Written, action, version = Version, revision = 2,
                    invitationId = (Guid?)null, treeRevision = 8 })
                : Json(new { orgId = Invited, requestId = Written, action, version = Version, revision = Version });
        }
    }

    private sealed partial class PersonalBrowser
    {
        private async Task<JsonElement> ReadPersonal(string suffix = "", HttpStatusCode expected = HttpStatusCode.OK)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Personal + suffix);
            request.Headers.Add("X-Expected-Subject", subject);
            using var response = await me.SendAsync(request);
            Assert.Equal(expected, response.StatusCode);
            return expected == HttpStatusCode.OK ? await response.Content.ReadFromJsonAsync<JsonElement>() : default;
        }

        private async Task<HttpResponseMessage> PostPersonal(string path, object body, bool csrf = true)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/me/api/security/" + path);
            request.Headers.Add("X-Expected-Subject", subject);
            request.Headers.Add("Origin", Account.GetLeftPart(UriPartial.Authority));
            if (csrf)
            {
                var token = await me.GetFromJsonAsync<JsonElement>("/me/api/antiforgery");
                request.Headers.Add("X-XSRF-Token", token.GetProperty("token").GetString());
            }
            request.Content = JsonContent.Create(body);
            return await me.SendAsync(request);
        }

        private async Task<HttpResponseMessage> Hosted(string ticket, string path, object? body = null, string? csrf = null)
        {
            using var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, path);
            request.Headers.Add(PandaAuthProfileApi.HostedSecurityTicketHeader, ticket);
            if (csrf is not null) request.Headers.Add("RequestVerificationToken", csrf);
            if (body is not null) request.Content = JsonContent.Create(body);
            return await issuer.SendAsync(request);
        }

        private async Task<(string Ticket, string State)> Launch()
        {
            using var launch = await PostPersonal("launch", new { });
            Assert.Equal(HttpStatusCode.OK, launch.StatusCode);
            var page = new Uri((await launch.Content.ReadFromJsonAsync<HostedSecurityCompletion>())!.Location);
            Assert.True(page.GetLeftPart(UriPartial.Path) == new Uri(Account, "/me/hosted-security").AbsoluteUri);
            var ticket = QueryHelpers.ParseQuery(page.Fragment[1..])["ticket"].ToString();
            using var session = await Hosted(ticket, PandaAuthProfileApi.HostedSecurityMfa + "/session");
            Assert.Equal(HttpStatusCode.OK, session.StatusCode);
            var current = await session.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(subject, current.GetProperty("subject").GetString());
            Assert.True(current.GetProperty("publicAccounts").GetBoolean());
            var location = new Uri(current.GetProperty("location").GetString()!);
            Assert.True(location.GetLeftPart(UriPartial.Path) == new Uri(Account, "/me/security").AbsoluteUri);
            return (ticket, QueryHelpers.ParseQuery(location.Fragment[1..])["state"].ToString());
        }

        private async Task<Guid> Confirm(string ticket, HostedOperationContext operation, SignIn signIn)
        {
            var confirmation = signIn.Confirmation(operation);
            using var missing = await Hosted(ticket, HostedOperationProofApi.Issue, confirmation);
            Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
            using var token = await Hosted(ticket, PandaAuthProfileApi.HostedSecurityMfa + "/antiforgery");
            Assert.Equal(HttpStatusCode.OK, token.StatusCode);
            var csrf = (await token.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
            using var grant = await Hosted(ticket, HostedOperationProofApi.Issue, confirmation, csrf);
            Assert.Equal(HttpStatusCode.OK, grant.StatusCode);
            return (await grant.Content.ReadFromJsonAsync<HostedOperationGrant>())!.ProofId;
        }

        internal async Task Answer(Scenario scenario, PersonalAnswer registry, string action, bool changed)
        {
            await Enter(scenario.Login, canManage: action != "leave");
            var list = await ReadPersonal();
            Assert.True(list.GetProperty("actionsEnabled").GetBoolean());
            var row = Assert.Single(list.GetProperty(action == "leave" ? "memberships" : "ownerInvitations").EnumerateArray());
            Assert.Equal(registry.TargetId, row.GetProperty("orgId").GetGuid());
            var (ticket, state) = await Launch();
            var input = new { key = row.GetProperty("actionKey").GetString(), state, action };
            using var review = await PostPersonal("organization-review", input);
            Assert.Equal(HttpStatusCode.OK, review.StatusCode);
            var summary = await review.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(registry.TargetId, summary.GetProperty("orgId").GetGuid());
            Assert.Equal(registry.Kind, summary.GetProperty("kind").GetString());
            Assert.Equal(action, summary.GetProperty("action").GetString());
            var requestId = summary.GetProperty("requestId").GetGuid();
            Assert.NotEqual(Guid.Empty, requestId);
            scenario.Clock.Now = scenario.Clock.Now.AddSeconds(30);
            registry.VerificationTime = scenario.Clock.Now.ToUnixTimeSeconds();
            var proofId = await Confirm(ticket, new(state, summary.GetProperty("intent").GetString()!), scenario.Login);
            Assert.Null(registry.Written);
            var decision = new { state, requestId, proofId };
            using var missing = await PostPersonal("organization-decision", decision, csrf: false);
            Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
            Assert.Null(registry.Written);
            if (changed) registry.Version++;
            using var result = await PostPersonal("organization-decision", decision);
            Assert.Equal(changed ? HttpStatusCode.Conflict : HttpStatusCode.ServiceUnavailable, result.StatusCode);
            Assert.True(result.Headers.Contains("X-Panda-Security-Handoff-Cleared"));
            using var replay = await PostPersonal("organization-decision", decision);
            Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
            if (changed)
            {
                Assert.Null(registry.Written);
                await ReadPersonal($"/receipts/{requestId:D}", HttpStatusCode.NotFound);
                return;
            }
            Assert.Equal(requestId, registry.Written);
            var pending = (await ReadPersonal()).GetProperty("pending");
            Assert.Equal(requestId, pending.GetProperty("requestId").GetGuid());
            await ReadPersonal($"/receipts/{Guid.NewGuid():D}", HttpStatusCode.NotFound);
            var receipt = await ReadPersonal($"/receipts/{requestId:D}");
            Assert.Equal(requestId, receipt.GetProperty("requestId").GetGuid());
            Assert.Equal(action, receipt.GetProperty("action").GetString());
            Assert.Equal(registry.TargetId, receipt.GetProperty("orgId").GetGuid());
            Assert.Equal(1, registry.Receipts);
            var after = await ReadPersonal();
            Assert.Equal(JsonValueKind.Null, after.GetProperty("pending").ValueKind);
            var memberships = after.GetProperty("memberships").EnumerateArray().ToArray();
            if (action == "leave")
            {
                Assert.Empty(memberships);
                return;
            }

            // Switch between the original administered organization and the newly claimed one.
            var accepted = action == "accept";
            Assert.Equal(accepted ? 2 : 1, memberships.Length);
            Assert.All(memberships, m => Assert.True(m.GetProperty("canManage").GetBoolean()));
            var browser = scenario.First;
            var session = await browser.Enter();
            using var all = await browser.Send("/org/api/organizations", session);
            Assert.Equal(HttpStatusCode.OK, all.StatusCode);
            var directory = (await all.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("items").EnumerateArray();
            Assert.Equal(memberships.Select(m => m.GetProperty("orgId").GetGuid()),
                directory.Select(m => m.GetProperty("orgId").GetGuid()));
            using var other = await browser.Send($"/org/api/organizations/{registry.TargetId:D}", session);
            Assert.Equal(accepted ? HttpStatusCode.OK : HttpStatusCode.NotFound, other.StatusCode);
            if (accepted)
            {
                var claimed = await other.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(registry.TargetId, claimed.GetProperty("orgId").GetGuid());
                Assert.Equal("owner", claimed.GetProperty("role").GetString());
            }
            using var original = await browser.Send(Detail, session);
            Assert.Equal(HttpStatusCode.OK, original.StatusCode);
            Assert.Equal("admin", (await original.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("role").GetString());
        }
    }

    [Theory]
    [InlineData("accept", false)]
    [InlineData("decline", false)]
    [InlineData("leave", false)]
    [InlineData("accept", true)]
    public Task Personal_answer_requires_a_live_proof_and_the_original_version(string action, bool changed)
    {
        var registry = new PersonalAnswer(action);
        return WithHosts(s => s.Personal.Answer(s, registry, action, changed), registry);
    }
}
