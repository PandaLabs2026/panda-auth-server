using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminGrantTests
{
    private const string Tenant = "t9876";
    private const string Instance = "test-application";
    private const string Operation = "admin.tenant.update-application-admin";
    private static readonly Guid Qualification = Guid.Parse("7e957519-eaf1-4f05-b04d-fd5bf553bc05");

    [PostgresFact]
    public async Task Current_tenant_admin_can_read_grant_and_revoke_with_operation_bound_proofs()
    {
        await using var fixture = await CreateFixtureAsync();
        using var browser = await SignInAsync(fixture);
        var target = await AddAccountAsync(fixture);
        using var apps = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminApps);
        Assert.Equal(HttpStatusCode.OK, apps.StatusCode);
        Assert.Equal(new(Instance, "Isolated test app") { WritesEnabled = true },
            Assert.Single((await apps.Content.ReadFromJsonAsync<TenantApplicationAdminApp[]>())!));
        var path = PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, target);
        var accountsPath = PandaAuthAdminApi.TenantApplicationAdminAccounts(Instance) + "?page=1&pageSize=1";
        var accountsV2Path = PandaAuthAdminApi.TenantApplicationAdminAccountsV2(Instance);
        var operationsPath = PandaAuthAdminApi.TenantApplicationAdminOperations(Instance) + "?page=1&pageSize=1";
        Assert.Empty((await browser.GetFromJsonAsync<JsonElement>(accountsPath)).GetProperty("items").EnumerateArray());
        Assert.Equal(new(false, 0), await browser.GetFromJsonAsync<TenantApplicationAdminState>(path));

        var grant = new TenantApplicationAdminChange(true, 0, Guid.NewGuid());
        using var missingProof = await ChangeAsync(browser, path, grant);
        Assert.Equal(HttpStatusCode.Forbidden, missingProof.StatusCode);
        Assert.True(missingProof.Headers.Contains(MfaOperationGrantGate.GrantRequiredHeader));
        var grantBinding = await missingProof.Content.ReadFromJsonAsync<JsonElement>();
        var proof = await IssueProofAsync(fixture, browser, grantBinding);

        using var wrongOperation = await ChangeAsync(browser, path, grant with { OperationId = Guid.NewGuid() }, proof);
        Assert.Equal(HttpStatusCode.Forbidden, wrongOperation.StatusCode);
        using var burnedProof = await ChangeAsync(browser, path, grant, proof);
        Assert.Equal(HttpStatusCode.Forbidden, burnedProof.StatusCode);
        Assert.Equal(new(false, 0), await browser.GetFromJsonAsync<TenantApplicationAdminState>(path));

        var validProof = await IssueProofAsync(fixture, browser, grantBinding);
        using var granted = await ChangeAsync(browser, path, grant, validProof);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
        Assert.Equal(new(true, 1), await granted.Content.ReadFromJsonAsync<TenantApplicationAdminState>());
        var admin = Assert.Single((await browser.GetFromJsonAsync<JsonElement>(accountsPath)).GetProperty("items").EnumerateArray());
        Assert.Equal(target, admin.GetProperty("subject").GetString());
        Assert.Equal(1, admin.GetProperty("revision").GetInt64());

        await using (var profiles = fixture.Context())
        {
            profiles.UserProfiles.Add(new UserProfile { UserId = target, DisplayName = "App operator", Revision = new string('a', 32) });
            await profiles.SaveChangesAsync();
        }
        var current = Assert.Single((await browser.GetFromJsonAsync<JsonElement>(accountsV2Path)).GetProperty("items").EnumerateArray());
        Assert.Equal(target, current.GetProperty("subject").GetString());
        Assert.Equal("App operator", current.GetProperty("displayName").GetString());
        Assert.Equal(1, current.GetProperty("revision").GetInt64());
        Assert.False(current.TryGetProperty("userName", out _));

        using var conflict = await ChangeAsync(browser, path, grant with { Active = false });
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        var revoke = new TenantApplicationAdminChange(false, 1, Guid.NewGuid());
        using var revokeChallenge = await ChangeAsync(browser, path, revoke);
        Assert.Equal(HttpStatusCode.Forbidden, revokeChallenge.StatusCode);
        var revokeProof = await IssueProofAsync(fixture, browser, await revokeChallenge.Content.ReadFromJsonAsync<JsonElement>());
        using var revoked = await ChangeAsync(browser, path, revoke, revokeProof);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(new(false, 2), await revoked.Content.ReadFromJsonAsync<TenantApplicationAdminState>());
        Assert.Empty((await browser.GetFromJsonAsync<JsonElement>(accountsPath)).GetProperty("items").EnumerateArray());
        var history = await browser.GetFromJsonAsync<JsonElement>(operationsPath);
        Assert.Equal(2, history.GetProperty("total").GetInt32());
        var recent = Assert.Single(history.GetProperty("items").EnumerateArray());
        Assert.Equal(target, recent.GetProperty("subject").GetString());
        Assert.False(recent.GetProperty("active").GetBoolean());
        Assert.False(recent.TryGetProperty("qualificationId", out _));
        using var unknown = await browser.GetAsync($"{PandaAuthAdminApi.TenantApplicationAdminApps}/unknown/accounts");
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);

        using var replay = await ChangeAsync(browser, path, grant);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        Assert.Equal(new(true, 1), await replay.Content.ReadFromJsonAsync<TenantApplicationAdminState>());
        Assert.Equal(new(false, 2), await browser.GetFromJsonAsync<TenantApplicationAdminState>(path));

        await using var db = fixture.Context();
        var audit = await db.TenantApplicationAdminOperations.OrderBy(row => row.Revision).ToListAsync();
        Assert.Collection(audit,
            row =>
            {
                Assert.Equal((Tenant, Instance, target, fixture.UserId, grant.OperationId, Qualification),
                    (row.Tenant, row.InstanceKey, row.Subject, row.ActorSubject, (Guid?)row.OperationId, row.QualificationId));
            },
            row =>
            {
                Assert.Equal(revoke.OperationId, row.OperationId);
                Assert.Null(row.QualificationId);
            });
    }

    [PostgresFact]
    public async Task Import_requires_the_frozen_qualification_and_binds_it_to_the_proof_and_replay()
    {
        await using var fixture = await CreateFixtureAsync(writesEnabled: false, importEnabled: true);
        using var browser = await SignInAsync(fixture);
        var target = await AddAccountAsync(fixture);
        var path = PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, target);
        var sourceOperation = Guid.NewGuid();
        var stale = Guid.NewGuid();

        using var drift = await ImportAsync(stale);
        Assert.Equal(HttpStatusCode.Conflict, drift.StatusCode);
        Assert.Equal("qualification_changed", (await drift.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        Assert.Equal(new(false, 0), await browser.GetFromJsonAsync<TenantApplicationAdminState>(path));

        using var challenge = await ImportAsync(Qualification);
        Assert.Equal(HttpStatusCode.Forbidden, challenge.StatusCode);
        var binding = await challenge.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(Qualification.ToString("D"), binding.GetProperty("parameters").GetProperty("expectedQualificationId").GetString());
        using var ordinaryWrite = await ImportAsync(null);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ordinaryWrite.StatusCode);
        var unrelatedBinding = JsonSerializer.SerializeToElement(new
        {
            operation = binding.GetProperty("operation"),
            targetId = binding.GetProperty("targetId"),
            parameters = binding.GetProperty("parameters").EnumerateObject()
                .Where(item => item.Name != "expectedQualificationId")
                .ToDictionary(item => item.Name, item => item.Value),
        });
        var proof = await IssueProofAsync(fixture, browser, unrelatedBinding);
        using var differentIntent = await ImportAsync(Qualification, proof);
        Assert.Equal(HttpStatusCode.Forbidden, differentIntent.StatusCode);
        Assert.Equal(new(false, 0), await browser.GetFromJsonAsync<TenantApplicationAdminState>(path));

        var importProof = await IssueProofAsync(fixture, browser, binding);
        using var imported = await ImportAsync(Qualification, importProof);
        Assert.Equal(HttpStatusCode.OK, imported.StatusCode);
        using var retry = await ImportAsync(Qualification);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        using var changedRetry = await ImportAsync(stale);
        Assert.Equal(HttpStatusCode.Conflict, changedRetry.StatusCode);
        await using var db = fixture.Context();
        var audit = await db.TenantApplicationAdminOperations.SingleAsync(row => row.Subject == target);
        Assert.Equal((sourceOperation, fixture.UserId, (Guid?)Qualification, 1L),
            (audit.OperationId, audit.ActorSubject, audit.QualificationId, audit.Revision));

        async Task<HttpResponseMessage> ImportAsync(Guid? expected, Guid? operationProof = null)
        {
            using var message = new HttpRequestMessage(HttpMethod.Put, path)
            {
                Content = JsonContent.Create(new
                {
                    active = true, expectedRevision = 0, operationId = sourceOperation, expectedQualificationId = expected,
                }),
            };
            if (operationProof is { } proofId)
                message.Headers.Add(MfaOperationGrantGate.GrantHeader, proofId.ToString("D"));
            return await browser.SendAsync(message);
        }
    }

    [PostgresTheory]
    [InlineData("member")]
    [InlineData("application-admin")]
    [InlineData("demoted")]
    public async Task A_current_tenant_admin_role_is_required_for_reads_and_writes(string role)
    {
        await using var fixture = await CreateFixtureAsync();
        using var browser = await SignInAsync(fixture, administrator: role == "demoted");
        await using var db = fixture.Context();
        if (role == "demoted")
            await db.UserRoles.Where(row => row.UserId == fixture.UserId).ExecuteDeleteAsync();
        if (role == "application-admin")
        {
            db.TenantApplicationAdminOperations.Add(new TenantApplicationAdminOperation
            {
                Tenant = Tenant, InstanceKey = Instance, Subject = fixture.UserId, ActorSubject = fixture.UserId,
                Active = true, Revision = 1, QualificationId = Qualification, OperationId = Guid.NewGuid(),
                OccurredAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        using var list = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminApps);
        Assert.Equal(HttpStatusCode.Forbidden, list.StatusCode);
        using var accounts = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminAccounts(Instance));
        Assert.Equal(HttpStatusCode.Forbidden, accounts.StatusCode);
        using var operations = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminOperations(Instance));
        Assert.Equal(HttpStatusCode.Forbidden, operations.StatusCode);
        var target = await AddAccountAsync(fixture);
        using var put = await ChangeAsync(browser, PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, target),
            new(true, 0, Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.Forbidden, put.StatusCode);
        Assert.False(put.Headers.Contains(MfaOperationGrantGate.GrantRequiredHeader));
        Assert.False(await db.TenantApplicationAdminOperations.AnyAsync(row => row.Subject == target));
    }

    [PostgresFact]
    public async Task Other_tenant_unknown_objects_expired_proof_and_disabled_writes_cannot_change_access()
    {
        await using var fixture = await CreateFixtureAsync();
        using var browser = await SignInAsync(fixture);
        var target = await AddAccountAsync(fixture);
        using var foreign = await browser.GetAsync(new Uri("https://t9875-auth.pandacloud.cc"
            + PandaAuthAdminApi.TenantApplicationAdminApps));
        Assert.Equal(HttpStatusCode.MisdirectedRequest, foreign.StatusCode);
        using var unregistered = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminAccount("other-app", target));
        Assert.Equal(HttpStatusCode.NotFound, unregistered.StatusCode);
        using var unknown = await browser.GetAsync(PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, Guid.NewGuid().ToString()));
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        var path = PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, target);
        var grant = new TenantApplicationAdminChange(true, 0, Guid.NewGuid());
        using var challenge = await ChangeAsync(browser, path, grant);
        Assert.Equal(HttpStatusCode.Forbidden, challenge.StatusCode);
        var proof = await IssueProofAsync(fixture, browser, await challenge.Content.ReadFromJsonAsync<JsonElement>());
        await using var db = fixture.Context();
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(1, await db.MfaChallenges.Where(row => row.Id == proof)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.ExpiresAt, now)));
        using var expired = await ChangeAsync(browser, path, grant, proof);
        Assert.Equal(HttpStatusCode.Forbidden, expired.StatusCode);
        Assert.False(await db.TenantApplicationAdminOperations.AnyAsync());

        const string foreignTenant = "t9875";
        await using var frozen = await CreateFixtureAsync(writesEnabled: false, tenant: foreignTenant);
        using var frozenBrowser = await SignInAsync(frozen, tenant: foreignTenant);
        using var crossTenant = new HttpRequestMessage(HttpMethod.Get, PandaAuthAdminApi.TenantApplicationAdminApps);
        crossTenant.Headers.Authorization = frozenBrowser.DefaultRequestHeaders.Authorization;
        using var otherIssuer = await browser.SendAsync(crossTenant);
        Assert.Equal(HttpStatusCode.Unauthorized, otherIssuer.StatusCode);
        var frozenTarget = await AddAccountAsync(frozen);
        using var rejected = await ChangeAsync(frozenBrowser, PandaAuthAdminApi.TenantApplicationAdminAccount(Instance, frozenTarget), grant);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, rejected.StatusCode);
        Assert.False(rejected.Headers.Contains(MfaOperationGrantGate.GrantRequiredHeader));
    }

    private static Uri TenantOrigin(string tenant) => new($"https://{tenant}-auth.pandacloud.cc/");

    private static Task<SecurityProtocolFixture> CreateFixtureAsync(bool writesEnabled = true, string tenant = Tenant, bool importEnabled = false)
        => SecurityProtocolFixture.CreateAsync(
            services => services.AddScoped<ITenantApplicationAdminQualification, FixtureQualification>(),
            new Dictionary<string, string>
            {
                ["Auth:Issuer"] = TenantOrigin(tenant).AbsoluteUri,
                ["Auth:HttpsRequired"] = "true",
                ["Auth:TenantRouting:Enabled"] = "true",
                ["Auth:TenantRouting:Bindings:0:TenantId"] = tenant,
                ["Auth:TenantRouting:Bindings:0:Product"] = "PandaAuth",
                ["Auth:TenantRouting:Bindings:0:Zone"] = "",
                ["Auth:TenantApplicationAdmin:DedicatedTenant"] = tenant,
                ["Auth:TenantApplicationAdmin:WritesEnabled"] = writesEnabled.ToString(),
                ["Auth:TenantApplicationAdmin:MigrationImportEnabled"] = importEnabled.ToString(),
                [$"Auth:TenantApplicationAdmin:Applications:{Instance}"] = "Isolated test app",
            });

    private static async Task<HttpClient> SignInAsync(SecurityProtocolFixture fixture, bool administrator = true, string tenant = Tenant)
    {
        var origin = TenantOrigin(tenant);
        var callback = new Uri(origin, "admin/test-callback");
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        await fixture.EnableTotpAsync(administrator);
        var browser = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = origin, AllowAutoRedirect = false, HandleCookies = true,
        });
        var tokens = await fixture.IssueAsync(browser, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope,
            callbackUri: callback);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        return browser;
    }

    private static async Task<string> AddAccountAsync(SecurityProtocolFixture fixture)
    {
        await using var db = fixture.Context();
        var user = new PandaUser();
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user.Id;
    }

    private static async Task<Guid> IssueProofAsync(SecurityProtocolFixture fixture, HttpClient browser, JsonElement binding)
    {
        Assert.Equal(Operation, binding.GetProperty("operation").GetString());
        await using var db = fixture.Context();
        await db.TotpFactors.Where(row => row.UserId == fixture.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.LastAcceptedTimeStep, (long?)null));
        using var response = await browser.PostAsJsonAsync("/admin-api/mfa-grants", new
        {
            operation = Operation,
            targetId = binding.GetProperty("targetId").GetString(),
            parameters = binding.GetProperty("parameters"),
            currentPassword = fixture.AdminPassword,
            totpCode = fixture.CurrentTotpCode(),
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("grantId").GetGuid();
    }

    private static async Task<HttpResponseMessage> ChangeAsync(HttpClient client, string path, TenantApplicationAdminChange change, Guid? proof = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, path) { Content = JsonContent.Create(change) };
        if (proof is not null) request.Headers.Add(MfaOperationGrantGate.GrantHeader, proof.ToString());
        return await client.SendAsync(request);
    }

    private sealed class FixtureQualification(PandaAuthDbContext db) : ITenantApplicationAdminQualification
    {
        public Task<Guid?> GetQualificationAsync(string instanceKey, string subject, CancellationToken cancellationToken)
        {
            Assert.Null(db.Database.CurrentTransaction);
            Assert.Equal(Instance, instanceKey);
            Assert.False(string.IsNullOrWhiteSpace(subject));
            return Task.FromResult<Guid?>(Qualification);
        }
    }
}
