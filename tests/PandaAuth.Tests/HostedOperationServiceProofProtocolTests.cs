using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class HostedOperationServiceProofProtocolTests
{
    private const string Client = "account-proof-fixture";
    private const string Other = "unrelated-machine";
    private const string Issuer = "https://auth.pandacloud.cc/";

    [PostgresFact]
    public async Task Service_redeems_only_matching_live_one_use_proof()
    {
        await using var fixture = await FixtureAsync();
        using var http = ClientFor(fixture);
        await RegisterAsync(fixture, Client, HostedOperationProofApi.ServiceScope, HostedOperationProofApi.ServiceAudience);
        await RegisterAsync(fixture, Other, HostedOperationProofApi.ServiceScope, HostedOperationProofApi.ServiceAudience);
        await RegisterAsync(fixture, Client, "fixture.wrong-scope", HostedOperationProofApi.ServiceAudience);
        await RegisterAsync(fixture, Client, "fixture.wrong-resource", "fixture-other-api");
        var session = Guid.NewGuid().ToString("N");
        var operation = new HostedOperationContext(new string('a', 43), new string('b', 64));
        await using (var scope = fixture.Host.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var user = await db.Users.SingleAsync(u => u.Id == fixture.UserId);
            user.Audience = AccountAudience.Public;
            db.TotpFactors.Add(new MfaTotpFactor
            {
                Id = Guid.NewGuid(), UserId = user.Id, ConfirmedAt = DateTimeOffset.UtcNow,
                CreatedAt = DateTimeOffset.UtcNow, KeyVersion = "fixture", Nonce = new byte[12],
                Ciphertext = new byte[20], Tag = new byte[16],
            });
            await db.SaveChangesAsync();
            await scope.ServiceProvider.GetRequiredService<SessionRevocationService>().RecordAsync(new AccountBrowserSession
            {
                UserId = user.Id, SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, session),
                SecurityVersion = AccountSecurityVersion.From(user), ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30),
            }, default);
        }
        var good = await TokenAsync(http, Client, HostedOperationProofApi.ServiceScope);
        var other = await TokenAsync(http, Other, HostedOperationProofApi.ServiceScope);
        var wrongScope = await TokenAsync(http, Client, "fixture.wrong-scope");
        var wrongResource = await TokenAsync(http, Client, "fixture.wrong-resource");

        async Task<Guid> Issue()
        {
            await using var scope = fixture.Host.Services.CreateAsyncScope();
            var user = await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>().Users
                .SingleAsync(u => u.Id == fixture.UserId);
            return Assert.IsType<Guid>(await scope.ServiceProvider.GetRequiredService<HostedOperationProof>()
                .IssueAsync(user, session, operation, default));
        }

        var proof = await Issue();
        var input = new HostedOperationServiceRedemption(fixture.UserId, session, operation, proof);
        using (var anonymous = await http.PostAsJsonAsync(HostedOperationProofApi.RedeemForService, input))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
            Assert.Contains(anonymous.Headers.WwwAuthenticate, value => value.Scheme == "Bearer");
        }
        using (var forged = await SendAsync(http, "forged-access-token", input))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
            Assert.Contains(forged.Headers.WwwAuthenticate, value => value.Scheme == "Bearer");
        }
        foreach (var token in new[] { other, wrongScope, wrongResource })
            Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, token, input));
        Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, good, input with { Subject = "other-account" }));
        Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, good,
            input with { Operation = operation with { State = new string('c', 43) } }));
        Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, good, input with { SessionId = Guid.NewGuid().ToString("N") }));

        proof = await Issue();
        input = input with { ProofId = proof };
        using var accepted = await SendAsync(http, good, input);
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        var result = await accepted.Content.ReadFromJsonAsync<HostedOperationServiceVerification>();
        Assert.Equal(fixture.UserId, result?.Subject);
        Assert.Equal(session, result?.SessionId);
        Assert.Equal(operation, result?.Operation);
        Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, good, input));
        var revoked = await Issue();
        await using (var scope = fixture.Host.Services.CreateAsyncScope())
            await scope.ServiceProvider.GetRequiredService<SessionRevocationService>()
                .RevokeAsync(PandaAuthSessionApi.SsoPartition, session, default);
        Assert.Equal(HttpStatusCode.Forbidden, await RedeemAsync(http, good, input with { ProofId = revoked }));
    }

    private static async Task<SecurityProtocolFixture> FixtureAsync() => await SecurityProtocolFixture.CreateAsync(
        settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Issuer.TrimEnd('/'), ["Auth:HttpsRequired"] = "true",
            ["Profile:HostedSecurityClientId"] = "account-web-fixture",
            [HostedOperationProof.EnabledKey] = "true",
            ["Profile:HostedOperationServiceProofEnabled"] = "true",
            ["Profile:HostedOperationServiceClientId"] = Client,
        });

    private static HttpClient ClientFor(SecurityProtocolFixture fixture) => fixture.Host.CreateClient(
        new WebApplicationFactoryClientOptions { BaseAddress = new Uri(Issuer), HandleCookies = false, AllowAutoRedirect = false });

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
            descriptor.ClientId = client; descriptor.ClientSecret = SecurityProtocolFixture.Secret;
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
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["client_id"] = clientId,
            ["client_secret"] = SecurityProtocolFixture.Secret, ["scope"] = scope,
        });
        using var response = await client.PostAsync("/connect/token", form);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    private static Task<HttpResponseMessage> SendAsync(HttpClient client, string token, HostedOperationServiceRedemption input)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, HostedOperationProofApi.RedeemForService)
        {
            Content = JsonContent.Create(input),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client.SendAsync(request);
    }

    private static async Task<HttpStatusCode> RedeemAsync(HttpClient client, string token, HostedOperationServiceRedemption input)
    {
        using var response = await SendAsync(client, token, input);
        return response.StatusCode;
    }
}
