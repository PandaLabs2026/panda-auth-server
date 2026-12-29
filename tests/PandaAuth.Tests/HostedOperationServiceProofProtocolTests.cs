using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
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
        if (OperatingSystem.IsLinux())
        {
            using var registration = new Registration(fixture.ConnectionString);
            Assert.Equal(0, await registration.Run());
            Assert.Equal(0, await registration.Run());
        }
        else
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

    [Fact]
    public void Production_token_and_redemption_require_the_private_channel_and_active_pair()
    {
        var builder = new HostApplicationBuilder(new HostApplicationBuilderSettings
            { EnvironmentName = Environments.Production, DisableDefaults = true });
        using var provider = builder.Services.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("127.0.0.1", 8099);
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        var values = builder.Configuration;
        values["Profile:HostedOperationServiceClientId"] = Client;
        values[HostedOperationProof.EnabledKey] = "true";
        bool Allowed() => HostedOperationServiceChannel.Allows(context, values, Client);
        Assert.False(Allowed());
        values["Profile:HostedOperationServiceProofEnabled"] = "true";
        Assert.True(Allowed());
        Assert.False(HostedOperationServiceChannel.Allows(context, values, Other));
        context.Request.Host = new HostString("auth.pandacloud.cc");
        Assert.False(Allowed());
        context.Request.Host = new HostString("127.0.0.1", 8099);
        context.Request.Scheme = "http";
        Assert.False(Allowed());
        context.Request.Scheme = "https";
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.4");
        Assert.False(Allowed());
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Request.QueryString = new QueryString("?unexpected=1");
        Assert.False(Allowed());
        context.Request.QueryString = QueryString.Empty;
        context.Request.Headers.Cookie = "test=fixture";
        Assert.False(Allowed());
        context.Request.Headers.Remove("Cookie");
        context.Request.Headers["Proxy-Authorization"] = "fixture";
        Assert.False(Allowed());
    }

    [Fact]
    public void Online_pair_is_disabled_by_default_and_cannot_run_with_maintenance_config()
    {
        var values = new ConfigurationBuilder().AddInMemoryCollection().Build();
        MachineRegistrationCommand.ValidateProofRuntime(values);
        values["Profile:HostedOperationServiceProofEnabled"] = "true";
        Assert.Throws<InvalidOperationException>(() => MachineRegistrationCommand.ValidateProofRuntime(values));
        values[HostedOperationProof.EnabledKey] = "true";
        values["Auth:Issuer"] = Issuer;
        values["Profile:HostedOperationServiceClientId"] = Client;
        values["Profile:HostedSecurityClientId"] = "panda-account-web";
        MachineRegistrationCommand.ValidateProofRuntime(values);
        values[Registration.Section + "Enabled"] = "true";
        Assert.Throws<InvalidOperationException>(() => MachineRegistrationCommand.ValidateProofRuntime(values));
        values[Registration.Section + "Enabled"] = "false";
        values["Profile:HostedOperationServiceClientId"] = "panda-account-web";
        Assert.Throws<InvalidOperationException>(() => MachineRegistrationCommand.ValidateProofRuntime(values));
    }

    [Fact]
    public async Task Registration_is_closed_without_an_exact_production_command_and_private_file()
    {
        Assert.True(MachineRegistrationCommand.IsRequested([Registration.Command]));
        if (!OperatingSystem.IsLinux()) return;
        using var registration = new Registration("Host=fixture.invalid;Username=fixture;Database=fixture");
        Assert.Equal(2, await registration.Run([Registration.Command, MachineRegistrationCommand.Argument]));
        Assert.Equal(2, await registration.Run(environment: Environments.Development));
        foreach (var (key, value) in new[]
        {
            (Registration.Section + "Enabled", "false"),
            (Registration.Section + "CallerId", "panda-account-web"),
            (Registration.Section + "Issuer", "https://fixture.invalid/"),
            (Registration.Section + "CallerSecret", SecurityProtocolFixture.Secret),
            (Registration.Section + "Scope", "other.machine.read"),
            ("Profile:HostedOperationServiceClientId", Other),
            ("Profile:HostedSecurityClientId", Client),
            ("Profile:HostedOperationServiceProofEnabled", "true"),
        })
        {
            var original = registration.Values[key];
            registration.Values[key] = value;
            Assert.Equal(2, await registration.Run());
            registration.Values[key] = original;
        }
        File.SetUnixFileMode(registration.FileName, UnixFileMode.UserRead | UnixFileMode.OtherRead);
        Assert.Equal(2, await registration.Run());
        Assert.DoesNotContain("registration_failed", registration.Output.ToString());
        Assert.DoesNotContain("fixture.invalid", registration.Output.ToString());
        Assert.DoesNotContain(SecurityProtocolFixture.Secret, registration.Output.ToString());
    }

    [PostgresFact]
    public async Task Registration_does_not_adopt_an_existing_consumer_or_rotate_credentials()
    {
        if (!OperatingSystem.IsLinux()) return;
        await using var fixture = await FixtureAsync();
        using var registration = new Registration(fixture.ConnectionString);
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var permission = Permissions.Prefixes.Scope + HostedOperationProofApi.ServiceScope;
        var database = registration.Values[Registration.Section + "Database"];
        registration.Values[Registration.Section + "Database"] = "other";
        Assert.Equal(2, await registration.Run());
        registration.Values[Registration.Section + "Database"] = database;
        var other = await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = Other, ClientType = ClientTypes.Confidential, ClientSecret = SecurityProtocolFixture.Secret,
            Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, permission }
        });
        Assert.Equal(2, await registration.Run());
        // Registration runs in a separate process. Verify durable results without priming
        // the web host's OpenIddict negative cache before the successful registration.
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var callers = db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().Where(row => row.ClientId == Client);
        var registeredScopes = db.Set<OpenIddictEntityFrameworkCoreScope>().AsNoTracking()
            .Where(row => row.Name == HostedOperationProofApi.ServiceScope);
        Assert.False(await registeredScopes.AnyAsync());
        Assert.False(await callers.AnyAsync());
        await applications.DeleteAsync(other);
        Assert.Equal(0, await registration.Run());
        Assert.True(await callers.AnyAsync());
        Assert.True(await registeredScopes.AnyAsync());
        var caller = await applications.FindByClientIdAsync(Client);
        Assert.NotNull(caller);
        Assert.Equal(new[] { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials, permission }.Order(),
            (await applications.GetPermissionsAsync(caller)).Order());
        Assert.Null(await applications.FindByClientIdAsync(HostedOperationProofApi.ServiceAudience));
        var registered = await scopes.FindByNameAsync(HostedOperationProofApi.ServiceScope);
        Assert.NotNull(registered);
        Assert.Equal(HostedOperationProofApi.ServiceAudience, Assert.Single(await scopes.GetResourcesAsync(registered)));
        File.WriteAllText(registration.FileName, SecurityProtocolFixture.Secret + "-changed");
        Assert.Equal(2, await registration.Run());
        File.WriteAllText(registration.FileName, SecurityProtocolFixture.Secret);
        Assert.True(await applications.ValidateClientSecretAsync(caller, SecurityProtocolFixture.Secret));
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, caller);
        descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        await applications.UpdateAsync(caller, descriptor);
        Assert.Equal(2, await registration.Run());
        Assert.DoesNotContain(SecurityProtocolFixture.Secret, registration.Output.ToString());
    }

    private sealed class Registration : IDisposable
    {
        internal const string Command = "--register-hosted-operation-service-only";
        internal const string Section = "Auth:HostedOperationRegistration:";
        internal readonly string FileName = Path.GetTempFileName();
        internal readonly StringWriter Output = new();
        internal IConfigurationRoot Values { get; }

        [System.Runtime.Versioning.SupportedOSPlatform("linux")]
        internal Registration(string connection)
        {
            File.SetUnixFileMode(FileName, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.WriteAllText(FileName, SecurityProtocolFixture.Secret + "\n");
            Values = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Migration"] = connection, ["Auth:Issuer"] = Issuer,
                ["Auth:Mfa:TotpEncryptionKey"] = Convert.ToBase64String(new byte[32]),
                ["Profile:HostedSecurityClientId"] = "panda-account-web",
                ["Profile:HostedOperationServiceClientId"] = Client,
                [Section + "Enabled"] = "true", [Section + "Issuer"] = Issuer,
                [Section + "CallerId"] = Client, [Section + "CallerSecretFile"] = FileName,
                [Section + "Database"] = new NpgsqlConnectionStringBuilder(connection).Database,
            }).Build();
        }

        internal Task<int> Run(string[]? args = null, string environment = "Production") =>
            MachineRegistrationCommand.RunAsync(args ?? [Command], Values,
                new HostApplicationBuilder(new HostApplicationBuilderSettings
                    { EnvironmentName = environment, DisableDefaults = true }).Environment, Output);

        public void Dispose()
        {
            Output.Dispose();
            File.Delete(FileName);
        }
    }

    private static async Task<SecurityProtocolFixture> FixtureAsync() => await SecurityProtocolFixture.CreateAsync(
        settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = Issuer.TrimEnd('/'), ["Auth:HttpsRequired"] = "true",
            ["Profile:HostedSecurityClientId"] = "panda-account-web",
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
