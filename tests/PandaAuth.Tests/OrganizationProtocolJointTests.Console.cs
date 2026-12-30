using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed partial class OrganizationProtocolJointTests
{
    private static readonly string[] ConsoleScopes =
    [
        "account.organizations.read",
        "account.organizations.register",
        "account.organizations.manage",
        "account.organizations.products",
        "account.organizations.audit",
        "account.organizations.legacy.read",
        "account.organizations.profile",
        "account.organizations.resources",
        "account.organizations.billing",
        "account.organizations.recovery.intake",
        "account.organizations.recovery.review",
        "account.organizations.recovery.custody",
    ];
    private const string DirectoryRead = "account.organizations.read";
    private const string DirectoryRegister = "account.organizations.register";
    private const string ConsoleCallback = "https://console.pandacloud.cc/callback/pandaauth";

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(false, false, true)]
#if ORGANIZATION_CONSOLE_JOINT
    [InlineData(true, true)]
#endif
    public async Task Console_requires_explicit_scope_and_role_and_checks_departure(bool projection, bool throughConsole, bool registered = false)
    {
        var clock = new LoginClock();
        var factor = RandomNumberGenerator.GetBytes(20);
        static string RandomValue() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var password = "Ax!7" + RandomValue();
        var credential = RandomValue();
        const string testScope = "account.organizations.preview.read";
        const string testRole = "organization-preview-reader";
        var expectedScope = registered ? testScope : DirectoryRead;
        var expectedRole = registered ? testRole : "organization-reader";
        await using var issuer = Issuer(clock, false, projection, registered);
        await issuer.StartAsync();
        await CheckDiscovery(issuer.GetTestServer());
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "operator",
            Email = "operator@example.test", EmailConfirmed = true };
        using (var scope = issuer.Services.CreateScope())
        {
            var services = scope.ServiceProvider;
            var users = services.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(user, password)).Succeeded);
            var roles = services.GetRequiredService<RoleService>();
            foreach (var role in new[] { "cloud-admin", expectedRole, "organization-auditor" })
            {
                Assert.True((await roles.CreateAsync(new PandaRole { Name = role })).Succeeded);
                Assert.True((await users.AddToRoleAsync(user, role)).Succeeded);
            }
            await Enroll(services, user, factor, clock.Now);
            var registration = new OpenIddictApplicationDescriptor
                {
                    ClientId = FirstPartyClients.CloudConsoleWeb, ClientType = ClientTypes.Confidential,
                    ConsentType = ConsentTypes.Implicit, ClientSecret = credential,
                    RedirectUris = { new Uri(ConsoleCallback) },
                    PostLogoutRedirectUris = { new Uri("https://console.pandacloud.cc/callback/logout/pandaauth") },
                    Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                        Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode,
                        Permissions.ResponseTypes.Code, Permissions.Scopes.Profile, Permissions.Scopes.Email,
                        Permissions.Scopes.Roles, Permissions.Prefixes.Scope + DirectoryRead,
                        Permissions.Prefixes.Scope + DirectoryRegister },
                    Requirements = { Requirements.Features.ProofKeyForCodeExchange },
                    Properties = { [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("platform") }
                };
            if (registered)
            {
                registration.Properties["operator_proof_role"] = JsonSerializer.SerializeToElement(testRole);
                registration.Properties["operator_proof_scope"] = JsonSerializer.SerializeToElement(testScope);
                registration.Permissions.Add(Permissions.Prefixes.Scope + testScope);
            }
            if (throughConsole)
                foreach (var scopeName in ConsoleScopes)
                    registration.Permissions.Add(Permissions.Prefixes.Scope + scopeName);
            await services.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(registration);
        }
        using var browser = new HttpClient(new CookieContainerHandler { InnerHandler = issuer.GetTestServer().CreateHandler() })
            { BaseAddress = Account };
        async Task Withdraw()
        {
            using var scope = issuer.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            var current = await users.FindByIdAsync(user.Id);
            Assert.True((await users.RemoveFromRoleAsync(current!, expectedRole)).Succeeded);
        }
#if ORGANIZATION_CONSOLE_JOINT
        if (throughConsole)
        {
            await WithConsole(issuer.GetTestServer(), credential, browser,
                new SignIn(user.Email!, password, factor, clock), user.Id, Withdraw);
            return;
        }
#endif
        var verifier = RandomValue();
        var state = RandomValue();
        var query = QueryHelpers.AddQueryString(PandaAuthEndpoints.Authorization, new Dictionary<string, string?>
        {
            ["client_id"] = FirstPartyClients.CloudConsoleWeb, ["redirect_uri"] = ConsoleCallback,
            ["scope"] = $"openid email profile roles {expectedScope} {DirectoryRegister}",
            ["response_type"] = "code", ["nonce"] = RandomValue(), ["state"] = state,
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        });
        using var start = await browser.GetAsync(query);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var redirect = await new SignIn(user.Email!, password, factor, clock).Complete(browser, start.Headers.Location!);
        Assert.True(redirect.GetLeftPart(UriPartial.Path) == ConsoleCallback);
        var args = QueryHelpers.ParseQuery(redirect.Query);
        Assert.True(args["state"] == state);
        using var client = issuer.GetTestClient();
        client.BaseAddress = new Uri("https://auth.pandacloud.cc/");
        using var body = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = FirstPartyClients.CloudConsoleWeb,
            ["client_secret"] = credential, ["redirect_uri"] = ConsoleCallback,
            ["code"] = args["code"].ToString(), ["code_verifier"] = verifier
        });
        using var token = await client.PostAsync(PandaAuthEndpoints.Token, body);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        using var document = JsonDocument.Parse(await token.Content.ReadAsStringAsync());
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            document.RootElement.GetProperty("access_token").GetString());

        async Task Verify(bool fresh, bool removed = false)
        {
            using var result = await client.GetAsync(PandaAuthEndpoints.Userinfo);
            Assert.Equal(HttpStatusCode.OK, result.StatusCode);
            using var json = JsonDocument.Parse(await result.Content.ReadAsStringAsync());
            var info = json.RootElement;
            Assert.Equal(user.Id, info.GetProperty("sub").GetString());
            var granted = (projection || registered) && !removed;
            Assert.Equal(granted, info.TryGetProperty("organization_scopes", out var grants));
            if (granted) Assert.Equal(expectedScope, Assert.Single(grants.EnumerateArray()).GetString());
            Assert.Equal(granted && fresh, info.TryGetProperty("organization_totp_at", out _));
        }

        await Verify(true);
        if (registered)
        {
            // Simulate a separate registration writer that cannot invalidate this issuer's cache.
            using var scope = issuer.Services.CreateScope();
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var store = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication>>();
            var app = await store.FindByClientIdAsync(FirstPartyClients.CloudConsoleWeb, default);
            Assert.NotNull(app);
            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, app);
            var permission = Permissions.Prefixes.Scope + testScope;
            Assert.True(descriptor.Permissions.Remove(permission));
            await apps.PopulateAsync(app, descriptor);
            await store.UpdateAsync(app, default);
            await Verify(true, removed: true);
            descriptor.Permissions.Add(permission);
            await apps.PopulateAsync(app, descriptor);
            await store.UpdateAsync(app, default);
            await Verify(true);
            descriptor.Properties.Remove("operator_proof_scope");
            await apps.PopulateAsync(app, descriptor);
            await store.UpdateAsync(app, default);
            await Verify(true, removed: true);
            descriptor.Properties["operator_proof_scope"] = JsonSerializer.SerializeToElement(testScope);
            await apps.PopulateAsync(app, descriptor);
            await store.UpdateAsync(app, default);
            await Verify(true);
        }
        clock.Now = clock.Now.AddMinutes(6);
        await Verify(false);
        await Withdraw();
        using var after = await client.GetAsync(PandaAuthEndpoints.Userinfo);
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);
    }
}
