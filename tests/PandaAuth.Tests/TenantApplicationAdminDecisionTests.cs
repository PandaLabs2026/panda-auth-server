using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminDecisionTests
{
    private const string Tenant = "t9876";
    private const string Instance = "t9876-oasis";
    private const string Host = "t9876-auth.pandacloud.cc";
    private const string Client = "oasis-admin-decision-reader";
    private const string Scope = "oasis.admin.decision.read";
    private const string Resource = "tenant-application-admin-decision-api";
    private const string DecisionOrigin = "https://auth-services.test.example";
    private const string Path = "/internal/tenant-application-admin/v1/apps/" + Instance + "/decision";

    [PostgresFact]
    public async Task Decision_tracks_current_committed_qualification_grant_account_status_and_revocation()
    {
        await using var fixture = await CreateFixtureAsync();
        using var browser = CreateClient(fixture);
        await RegisterAsync(fixture, Client, Scope, Resource);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(browser, Client, Scope));
        var qualification = Guid.NewGuid();
        await using var db = fixture.Context();
        Assert.False(await AllowedAsync(browser, fixture.UserId, qualification));

        var operation = new TenantApplicationAdminOperation
        {
            Tenant = Tenant, InstanceKey = Instance, Subject = fixture.UserId, ActorSubject = fixture.UserId,
            OperationId = Guid.NewGuid(), Active = true, Revision = 1, QualificationId = qualification,
            OccurredAt = DateTimeOffset.UtcNow,
        };
        db.TenantApplicationAdminOperations.Add(operation);
        await db.SaveChangesAsync();
        Assert.True(await AllowedAsync(browser, fixture.UserId, qualification));
        Assert.False(await AllowedAsync(browser, fixture.UserId, Guid.NewGuid()));
        Assert.False(await AllowedAsync(browser, "other-account", qualification));

        await db.Users.Where(user => user.Id == fixture.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.Status, UserStatus.Frozen));
        Assert.False(await AllowedAsync(browser, fixture.UserId, qualification));
        await db.Users.Where(user => user.Id == fixture.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.Status, UserStatus.Active));
        db.TenantApplicationAdminOperations.Add(new TenantApplicationAdminOperation
        {
            Tenant = Tenant, InstanceKey = Instance, Subject = fixture.UserId, ActorSubject = fixture.UserId,
            Active = false, Revision = 2, QualificationId = null, OperationId = Guid.NewGuid(), OccurredAt = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();
        Assert.False(await AllowedAsync(browser, fixture.UserId, qualification));
    }

    [PostgresFact]
    public async Task Valid_tokens_for_another_resource_scope_or_machine_cannot_use_the_decision_route()
    {
        await using var fixture = await CreateFixtureAsync();
        using var browser = CreateClient(fixture);
        const string otherResourceScope = "fixture.different-resource";
        const string otherScope = "fixture.other-operation";
        await RegisterAsync(fixture, Client, Scope, Resource);
        await RegisterAsync(fixture, Client, otherScope, Resource);
        await RegisterAsync(fixture, Client, otherResourceScope, "fixture-api");
        await RegisterAsync(fixture, "other-service", Scope, Resource);
        var selection = new { subject = fixture.UserId, qualificationId = Guid.NewGuid() };
        using var publicOrigin = await browser.PostAsJsonAsync(Path, selection);
        Assert.Equal(HttpStatusCode.NotFound, publicOrigin.StatusCode);
        using var anonymous = await browser.PostAsJsonAsync(DecisionOrigin + Path, selection);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        foreach (var (clientId, scope) in new[] { (Client, otherResourceScope), (Client, otherScope), ("other-service", Scope) })
        {
            browser.DefaultRequestHeaders.Authorization = null;
            var token = await TokenAsync(browser, clientId, scope);
            browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var denied = await browser.PostAsJsonAsync(DecisionOrigin + Path, selection);
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        browser.DefaultRequestHeaders.Authorization = null;
        var goodToken = await TokenAsync(browser, Client, Scope);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", goodToken);
        using var wrongInstance = await browser.PostAsJsonAsync(DecisionOrigin + Path.Replace(Instance, "t9876-other"), selection);
        Assert.Equal(HttpStatusCode.NotFound, wrongInstance.StatusCode);
        using var wrongTenant = await browser.PostAsJsonAsync(new Uri("https://t9875-auth.pandacloud.cc" + Path), selection);
        Assert.Equal(HttpStatusCode.MisdirectedRequest, wrongTenant.StatusCode);

        using var malformed = await browser.PostAsJsonAsync(DecisionOrigin + Path, new { subject = fixture.UserId, qualificationId = Guid.Empty });
        Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
    }

    private static async Task<bool> AllowedAsync(HttpClient client, string subject, Guid qualificationId)
    {
        using var response = await client.PostAsJsonAsync(DecisionOrigin + Path, new { subject, qualificationId });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("allowed").GetBoolean();
    }

    private static Task<SecurityProtocolFixture> CreateFixtureAsync() => SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
    {
        ["Auth:Issuer"] = $"https://{Host}/",
        ["Auth:HttpsRequired"] = "true",
        ["Auth:TenantRouting:Enabled"] = "true",
        ["Auth:TenantRouting:Bindings:0:TenantId"] = Tenant,
        ["Auth:TenantRouting:Bindings:0:Product"] = "PandaAuth",
        ["Auth:TenantRouting:Bindings:0:Zone"] = "",
        ["Auth:TenantApplicationAdmin:DedicatedTenant"] = Tenant,
        [$"Auth:TenantApplicationAdmin:Applications:{Instance}"] = "Isolated Oasis",
        ["Auth:TenantApplicationAdmin:Decision:Origin"] = DecisionOrigin,
        ["Auth:TenantApplicationAdmin:Decision:InstanceKey"] = Instance,
        ["Auth:TenantApplicationAdmin:Decision:ClientId"] = Client,
    });

    private static HttpClient CreateClient(SecurityProtocolFixture fixture) => fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri($"https://{Host}/"), AllowAutoRedirect = false, HandleCookies = false,
    });

    private static async Task RegisterAsync(SecurityProtocolFixture fixture, string client, string scope, string resource)
    {
        await using var services = fixture.Host.Services.CreateAsyncScope();
        var scopes = services.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        if (await scopes.FindByNameAsync(scope) is null)
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = scope, Resources = { resource } });
        var apps = services.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var application = await apps.FindByClientIdAsync(client);
        var descriptor = new OpenIddictApplicationDescriptor();
        if (application is not null) await apps.PopulateAsync(descriptor, application);
        else
        {
            descriptor.ClientId = client;
            descriptor.ClientSecret = SecurityProtocolFixture.Secret;
            descriptor.ClientType = ClientTypes.Confidential;
            descriptor.Permissions.Add(Permissions.Endpoints.Token);
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
        }
        descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        if (application is not null) await apps.UpdateAsync(application, descriptor);
        else await apps.CreateAsync(descriptor);
    }

    private static async Task<string> TokenAsync(HttpClient client, string clientId, string scope)
    {
        using var request = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["client_id"] = clientId,
            ["client_secret"] = SecurityProtocolFixture.Secret, ["scope"] = scope,
        });
        using var response = await client.PostAsync("/connect/token", request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }
}
