using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Http;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminDecisionTests
{
    private const string App = "sample-suite";
    private const string Role = "entry";
    private const string Instance = "sample-instance";
    private const string Authority = "https://issuer.example.test/";
    private const string ProviderOrigin = "https://qualification.example.test/";
    private const string LookupClient = "sample-lookup";
    private const string LookupScope = "sample.qualification.read";
    private const string DecisionClient = "sample-consumer";
    private const string DecisionAudience = "sample-decision-api";
    private const string DecisionScope = "sample.decision.read";
    private const string Route = PandaAuthApplicationQualificationApi.Prefix + "/" + Instance + "/decision";

    [PostgresFact]
    public async Task Qualified_roles_bind_current_membership_renew_explicitly_and_revoke_without_the_provider()
    {
        var remote = new QualificationFixture();
        await using var fixture = await CreateQualifiedFixtureAsync(remote);
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync("admin-web", PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await fixture.RegisterClientAsync("sample-web", "sample.action", "sample-business-api");
        await RegisterDecisionClientsAsync(fixture);
        var recordId = await SeedApplicationAsync(fixture);

        using var machine = fixture.Browser();
        var decision = await MachineTokenAsync(machine, DecisionClient, DecisionScope);
        var other = await MachineTokenAsync(machine, "other-consumer", DecisionScope);
        var wrongScope = await MachineTokenAsync(machine, DecisionClient, "sample.other");
        var mixed = await MachineTokenAsync(machine, DecisionClient, DecisionScope + " sample.extra");
        using var admin = fixture.Browser();
        var adminTokens = await fixture.IssueAsync(admin, "admin-web", "openid roles " + PandaAuthAdminApi.Scope);
        var adminToken = adminTokens.GetProperty("access_token").GetString()!;
        admin.DefaultRequestHeaders.Authorization = new("Bearer", adminToken);

        var initialId = Guid.NewGuid();
        using var anonymous = await DecideAsync(machine, null, fixture.UserId, initialId);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        using var wrongClient = await DecideAsync(machine, other, fixture.UserId, initialId);
        Assert.Equal(HttpStatusCode.Forbidden, wrongClient.StatusCode);
        using var wrongPermission = await DecideAsync(machine, wrongScope, fixture.UserId, initialId);
        Assert.Equal(HttpStatusCode.Forbidden, wrongPermission.StatusCode);
        using var mixedPermission = await DecideAsync(machine, mixed, fixture.UserId, initialId);
        Assert.Equal(HttpStatusCode.Forbidden, mixedPermission.StatusCode);
        using var wrongInstance = await DecideAsync(machine, decision, fixture.UserId, initialId,
            PandaAuthApplicationQualificationApi.Prefix + "/other-instance/decision");
        Assert.Equal(HttpStatusCode.Forbidden, wrongInstance.StatusCode);
        using var human = await DecideAsync(machine, adminToken, fixture.UserId, initialId);
        Assert.Equal(HttpStatusCode.Forbidden, human.StatusCode);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, initialId));

        using var services = fixture.Host.Services.CreateScope();
        var claims = services.ServiceProvider.GetRequiredService<ApplicationRoleClaims>();
        Assert.Equal(new[] { "sample-suite/viewer" },
            await claims.GetCurrentRolesAsync("sample-web", recordId, fixture.UserId, ["sample-business-api"], default));

        using var noQualification = await ChangeAsync(fixture, admin, true);
        Assert.Equal(HttpStatusCode.Conflict, noQualification.StatusCode);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, initialId));

        remote.Current = initialId;
        using var granted = await ChangeAsync(fixture, admin, true);
        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        Assert.True(await AllowedAsync(machine, decision, fixture.UserId, initialId));

        var replacement = Guid.NewGuid();
        remote.Current = replacement;
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, replacement));
        remote.Unavailable = true;
        using var unavailable = await ChangeAsync(fixture, admin, true);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, replacement));
        remote.Unavailable = false;
        using var renewed = await ChangeAsync(fixture, admin, true);
        Assert.Equal(HttpStatusCode.NoContent, renewed.StatusCode);
        Assert.True(await AllowedAsync(machine, decision, fixture.UserId, replacement));
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, initialId));

        remote.Unavailable = true;
        var beforeRevoke = remote.Calls;
        using var revoked = await ChangeAsync(fixture, admin, false);
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);
        Assert.Equal(beforeRevoke, remote.Calls);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, replacement));

        await using var confirmed = fixture.Context();
        var audit = await confirmed.AdminAuditLogs.AsNoTracking().Where(item => item.Action == AdminAuditAction.ApplicationSetRoleGrant)
            .Select(item => item.Detail).ToListAsync();
        Assert.Equal(3, audit.Count);
        Assert.Contains(audit, entry => entry!.Contains(initialId.ToString(), StringComparison.Ordinal));
        Assert.Contains(audit, entry => entry!.Contains(replacement.ToString(), StringComparison.Ordinal));
        Assert.False(await confirmed.RegisteredApplicationRoleGrants.AnyAsync(row => row.RoleKey == Role));
    }

    [PostgresFact]
    public async Task Migration_grant_requires_the_snapshot_qualification_and_binds_it_to_mfa()
    {
        var snapshot = Guid.NewGuid();
        var replacement = Guid.NewGuid();
        var remote = new QualificationFixture { Current = snapshot };
        await using var fixture = await CreateQualifiedFixtureAsync(remote);
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience);
        await fixture.RegisterClientAsync("sample-web", "sample.action", "sample-business-api");
        await RegisterDecisionClientsAsync(fixture);
        await SeedApplicationAsync(fixture);
        using var admin = fixture.Browser();
        var adminTokens = await fixture.IssueAsync(admin, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope);
        admin.DefaultRequestHeaders.Authorization = new("Bearer", adminTokens.GetProperty("access_token").GetString()!);
        using var machine = fixture.Browser();
        var decision = await MachineTokenAsync(machine, DecisionClient, DecisionScope);

        using var imported = await ImportAsync(snapshot);
        Assert.Equal(HttpStatusCode.NoContent, imported.StatusCode);
        Assert.True(await AllowedAsync(machine, decision, fixture.UserId, snapshot));
        using var replay = await ImportAsync(snapshot);
        Assert.Equal(HttpStatusCode.NoContent, replay.StatusCode);

        remote.Current = replacement;
        using var stale = await ImportAsync(snapshot);
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        var calls = remote.Calls;
        using var tampered = await ImportAsync(replacement, approved: snapshot);
        Assert.Equal(HttpStatusCode.Forbidden, tampered.StatusCode);
        using var noProvider = await ImportAsync(replacement, role: "viewer");
        Assert.Equal(HttpStatusCode.Conflict, noProvider.StatusCode);
        using var invalid = await ImportAsync(Guid.Empty);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(calls, remote.Calls);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, replacement));

        await using var db = fixture.Context();
        var grant = await db.RegisteredApplicationRoleGrants.SingleAsync(item => item.RoleKey == Role);
        Assert.Equal(snapshot, grant.QualificationId);
        Assert.Single(await db.AdminAuditLogs.Where(item => item.Action == AdminAuditAction.ApplicationSetRoleGrant).ToListAsync());
        using var guardedRevoke = await fixture.SetApplicationRoleGrantAsync(admin, App, Role, fixture.UserId, false, snapshot);
        Assert.Equal(HttpStatusCode.BadRequest, guardedRevoke.StatusCode);
        using var revoke = await ChangeAsync(fixture, admin, false);
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        Assert.False(await AllowedAsync(machine, decision, fixture.UserId, snapshot));

        Task<HttpResponseMessage> ImportAsync(Guid expected, Guid? approved = null, string role = Role)
            => fixture.SetApplicationRoleGrantAsync(admin, App, role, fixture.UserId, true, expected, approved);
    }

    [Fact]
    public void Qualification_binding_rejects_reused_service_identity_and_private_platform_audience()
    {
        var settings = Settings();
        const string root = "Auth:ApplicationQualifications:Bindings:";
        foreach (var entry in settings.Where(item => item.Key.StartsWith(root + "0:", StringComparison.Ordinal)).ToArray())
            settings[entry.Key.Replace(root + "0:", root + "1:", StringComparison.Ordinal)] = entry.Value;
        settings[root + "1:InstanceKey"] = "second-instance";
        settings[root + "1:ApplicationKey"] = "second-suite";
        var duplicate = new ConfigurationBuilder().AddInMemoryCollection(settings.Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value))).Build();
        Assert.Throws<InvalidOperationException>(() =>
            PandaAuth.Server.Features.ApplicationQualifications.ApplicationQualificationRegistry.Load(duplicate, Authority));
        settings = Settings();
        settings[root + "0:DecisionAudience"] = PandaAuthAdminApi.Audience;
        var forbidden = new ConfigurationBuilder().AddInMemoryCollection(settings.Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value))).Build();
        Assert.Throws<InvalidOperationException>(() =>
            PandaAuth.Server.Features.ApplicationQualifications.ApplicationQualificationRegistry.Load(forbidden, Authority));
    }

    private static Dictionary<string, string> Settings() => new()
    {
        ["Auth:Issuer"] = Authority,
        ["Auth:RateLimit:MfaChallengeAccountPerMinute"] = "10",
        ["Auth:RateLimit:MfaChallengeIpPerMinute"] = "10",
        ["Auth:ApplicationQualifications:Bindings:0:ApplicationKey"] = App,
        ["Auth:ApplicationQualifications:Bindings:0:RoleKey"] = Role,
        ["Auth:ApplicationQualifications:Bindings:0:InstanceKey"] = Instance,
        ["Auth:ApplicationQualifications:Bindings:0:QualificationOrigin"] = ProviderOrigin,
        ["Auth:ApplicationQualifications:Bindings:0:LookupClientId"] = LookupClient,
        ["Auth:ApplicationQualifications:Bindings:0:LookupClientSecret"] = "synthetic-qualification-fixture-key",
        ["Auth:ApplicationQualifications:Bindings:0:LookupScope"] = LookupScope,
        ["Auth:ApplicationQualifications:Bindings:0:DecisionClientId"] = DecisionClient,
        ["Auth:ApplicationQualifications:Bindings:0:DecisionAudience"] = DecisionAudience,
        ["Auth:ApplicationQualifications:Bindings:0:DecisionScope"] = DecisionScope,
    };

    private static Task<SecurityProtocolFixture> CreateQualifiedFixtureAsync(QualificationFixture source)
        => SecurityProtocolFixture.CreateAsync(settings: Settings(), configure: services =>
            services.ConfigureAll<HttpClientFactoryOptions>(options =>
                options.HttpMessageHandlerBuilderActions.Add(builder =>
                {
                    if (builder.Name?.EndsWith("ApplicationQualificationClient", StringComparison.Ordinal) == true)
                        builder.AdditionalHandlers.Add(new QualificationHandler(source));
                })));

    private static async Task RegisterDecisionClientsAsync(SecurityProtocolFixture fixture)
    {
        using var services = fixture.Host.Services.CreateScope();
        var clients = services.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = services.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        foreach (var (name, audience) in new[]
            { (DecisionScope, DecisionAudience), ("sample.other", DecisionAudience), ("sample.extra", "different-api") })
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { audience } });
        foreach (var id in new[] { DecisionClient, "other-consumer" })
            await clients.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = id, ClientSecret = SecurityProtocolFixture.Secret, ClientType = ClientTypes.Confidential,
                Permissions =
                {
                    Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, Permissions.Prefixes.Scope + DecisionScope,
                    Permissions.Prefixes.Scope + "sample.other", Permissions.Prefixes.Scope + "sample.extra",
                },
            });
    }

    private static async Task<string> SeedApplicationAsync(SecurityProtocolFixture fixture)
    {
        using var services = fixture.Host.Services.CreateScope();
        var clients = services.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var actor = (await clients.FindByClientIdAsync("sample-web"))!;
        var recordId = (await clients.GetIdAsync(actor))!;
        await using var db = fixture.Context();
        db.RegisteredApplications.Add(new()
        {
            Key = App, DisplayName = "Example Suite", AdminUrl = "https://suite.example.test/admin", Status = RegisteredApplication.EnabledStatus,
        });
        db.RegisteredApplicationBindings.AddRange(
            new() { ApplicationKey = App, Kind = RegisteredApplicationBinding.Client, Identifier = "sample-web", ClientRecordId = recordId },
            new() { ApplicationKey = App, Kind = RegisteredApplicationBinding.Resource, Identifier = "sample-business-api" });
        foreach (var role in new[] { Role, "viewer" })
        {
            db.RegisteredApplicationRoles.Add(new() { ApplicationKey = App, RoleKey = role, DisplayName = role, Protected = role == Role });
            db.RegisteredApplicationRoleResources.Add(new() { ApplicationKey = App, RoleKey = role, Audience = "sample-business-api" });
            // Existing grants must never be interpreted as qualified just because configuration was added.
            db.RegisteredApplicationRoleGrants.Add(new() { ApplicationKey = App, RoleKey = role, Subject = fixture.UserId });
        }
        await db.SaveChangesAsync();
        return recordId;
    }

    private static async Task<string> MachineTokenAsync(HttpClient client, string id, string scope)
    {
        using var input = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["client_id"] = id,
            ["client_secret"] = SecurityProtocolFixture.Secret, ["scope"] = scope,
        });
        using var response = await client.PostAsync(PandaAuthEndpoints.Token, input);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var result = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return result.RootElement.GetProperty("access_token").GetString()!;
    }

    private static async Task<HttpResponseMessage> DecideAsync(HttpClient client, string? token, string subject,
        Guid qualificationId, string route = Route)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, route)
        {
            Content = JsonContent.Create(new ApplicationQualificationDecisionRequest(subject, qualificationId)),
        };
        if (token is not null) request.Headers.Authorization = new("Bearer", token);
        return await client.SendAsync(request);
    }

    private static async Task<bool> AllowedAsync(HttpClient client, string token, string subject, Guid qualificationId)
    {
        using var response = await DecideAsync(client, token, subject, qualificationId);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        return (await response.Content.ReadFromJsonAsync<ApplicationQualificationDecision>())!.Allowed;
    }

    private static Task<HttpResponseMessage> ChangeAsync(SecurityProtocolFixture fixture, HttpClient client, bool granted)
        => fixture.SetApplicationRoleGrantAsync(client, App, Role, fixture.UserId, granted);

    private sealed class QualificationFixture
    {
        internal Guid? Current { get; set; }
        internal bool Unavailable { get; set; }
        internal int Calls { get; set; }
    }

    private sealed class QualificationHandler(QualificationFixture source) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri == new Uri(new Uri(Authority), PandaAuthEndpoints.Token))
            {
                var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(ct));
                Assert.Equal(GrantTypes.ClientCredentials, form["grant_type"].ToString());
                Assert.Equal(LookupClient, form["client_id"].ToString());
                Assert.Equal(LookupScope, form["scope"].ToString());
                return Json(new { access_token = "fixture-qualification-token", token_type = "Bearer", expires_in = 60 });
            }
            source.Calls++;
            Assert.Equal(new Uri(new Uri(ProviderOrigin), PandaAuthApplicationQualificationApi.Qualification(Instance)), request.RequestUri);
            Assert.Equal("fixture-qualification-token", request.Headers.Authorization?.Parameter);
            var subject = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
            Assert.False(string.IsNullOrEmpty(subject.GetProperty("subject").GetString()));
            return source.Unavailable ? new(HttpStatusCode.ServiceUnavailable) : Json(new { qualificationId = source.Current });
        }

        private static HttpResponseMessage Json(object payload) => new(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(payload),
            Headers = { CacheControl = new CacheControlHeaderValue { NoStore = true } },
        };
    }
}
