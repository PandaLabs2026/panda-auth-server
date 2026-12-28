extern alias AccountWeb;
extern alias OrgHost;

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using Center = OrgHost::OrganizationHost;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed partial class OrganizationProtocolJointTests
{
    // Match the standalone Account client and its distinct machine-only session client.
    private const string Web = "panda-account-web";
    private const string State = PublicWebClientRegistrationCommand.AccountSessionClient;
    private const string Session = "/me/api/session";
    private const string Personal = "/me/api/personal-organizations";
    private static readonly Uri WebCallback = new(Account, "/me/callback/login/pandaauth");
    private static readonly Uri WebLogout = new(Account, "/me/callback/logout/pandaauth");

    private static async Task RegisterWeb(IServiceProvider services, string webSecret, string stateSecret)
    {
        await services.GetRequiredService<IOpenIddictScopeManager>().CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaAuthSessionApi.Scope, Resources = { PandaAuthSessionApi.Audience }
        });
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        foreach (var name in new[] { ProfileScopes.Read, ProfileScopes.Write })
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name, Resources = { ProfileScopes.Resource } });
        var apps = services.GetRequiredService<IOpenIddictApplicationManager>();
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = State, ClientSecret = stateSecret, ClientType = ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
            Permissions = { Permissions.Endpoints.Token, Permissions.GrantTypes.ClientCredentials,
                Permissions.Prefixes.Scope + PandaAuthSessionApi.Scope }
        });
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = Web, ClientSecret = webSecret, ClientType = ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit, RedirectUris = { WebCallback }, PostLogoutRedirectUris = { WebLogout },
            Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code,
                Permissions.Scopes.Email, Permissions.Endpoints.Revocation, Permissions.GrantTypes.RefreshToken,
                Permissions.Scopes.Profile, Permissions.Scopes.Roles,
                Permissions.Prefixes.Scope + ProfileScopes.Read, Permissions.Prefixes.Scope + ProfileScopes.Write },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            Properties =
            {
                [AccountAdmission.AudienceProperty] = JsonSerializer.SerializeToElement("public"),
                [AccountAdmission.RegistrationProperty] = JsonSerializer.SerializeToElement(true)
            }
        });
    }

    // Dispatch all Web backchannels in process, including the loopback-shaped private session URLs.
    private sealed class WebTransport(HttpMessageInvoker issuer, Registry registry, string subject, string token)
        : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            if (uri.GetLeftPart(UriPartial.Authority) == Center.Issuer.TrimEnd('/') ||
                (request.Method == HttpMethod.Post && uri.AbsoluteUri == "http://127.0.0.1:5200" + uri.AbsolutePath &&
                 uri.AbsolutePath is PandaAuthSessionApi.Check or PandaAuthSessionApi.SsoCheck or
                     PandaAuthSessionApi.Revoke or PandaAuthSessionApi.SsoRevoke))
                return issuer.SendAsync(request, ct);

            Assert.Equal("http://127.0.0.1:5101", uri.GetLeftPart(UriPartial.Authority));
            Assert.False(request.Headers.Contains("Cookie"));
            Assert.True(request.Headers.Authorization?.Parameter == token);
            Assert.Equal(subject, Assert.Single(request.Headers.GetValues("X-Account-Subject")));
            Assert.Equal(Center.Issuer, Assert.Single(request.Headers.GetValues("X-Account-Issuer")));
            if (registry.Sales is { } sales && sales.Handles(uri))
                return sales.Respond(request, subject, ct);
            if (registry.Answer is { } answer)
                return answer.Respond(request, subject, ct);
            Assert.Equal(HttpMethod.Get, request.Method);
            var item = new { orgId = Organization, name = "Fixture", revision = 1, state = "active", role = "owner" };
            object body = uri.PathAndQuery switch
            {
                "/v1/registry/invitations" => Array.Empty<object>(),
                "/v1/registry/self/memberships" => new[] { new
                {
                    item.orgId, item.name, item.revision, item.state, organizationState = "active",
                    treeRevision = 1, version = 1, invitationId = (Guid?)null, expiresAt = (DateTimeOffset?)null
                } },
                "/v1/registry/self/organizations" => new
                {
                    items = registry.Withdrawn ? Array.Empty<object>() : new object[] { item }, next = (Guid?)null
                },
                _ => throw new InvalidOperationException("Unexpected Web backchannel.")
            };
            return Task.FromResult(new HttpResponseMessage { Content = JsonContent.Create(body) });
        }
    }

    private static WebApplicationFactory<AccountWeb::Program> WebHost(HttpMessageInvoker auth, Registry registry,
        string subject, string webSecret, string stateSecret, string registryToken)
    {
        return new WebApplicationFactory<AccountWeb::Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseTestServer();
            builder.UseSetting("Auth:Issuer", Center.Issuer);
            builder.UseSetting("Auth:IdpInternalBaseAddress", Center.Issuer);
            builder.UseSetting("Auth:PublicAccounts", "true");
            builder.UseSetting("Auth:DataProtectionKeyPath", "");
            builder.UseSetting("Auth:ClientId", Web);
            builder.UseSetting("Auth:ClientSecret", webSecret);
            builder.UseSetting("Auth:SessionState:ClientId", State);
            builder.UseSetting("Auth:SessionState:ClientSecret", stateSecret);
            builder.UseSetting(PandaAuthSessionApi.SharedLogoutEnabled, "true");
            builder.UseSetting("AccountCenter:PublicOrigin", Account.AbsoluteUri);
            builder.UseSetting("AccountCenter:UseStandaloneRoutes", "true");
            builder.UseSetting("AccountCenter:RegistrationEnabled", "true");
            builder.UseSetting("AccountCenter:OrganizationCenterEnabled", "true");
            if (registry.Answer is not null || registry.Sales is not null)
            {
                builder.UseSetting("Profile:Enabled", "true");
                builder.UseSetting("AccountCenter:HostedSecurityEnabled", "true");
                builder.UseSetting("AccountCenter:HostedSecuritySameOrigin", "true");
            }
            if (registry.Answer is not null)
                builder.UseSetting("AccountCenter:PersonalOrganizations:ActionsEnabled", "true");
            if (registry.Sales is not null)
            {
                const string settings = "AccountCenter:SalesAdministratorOffers:";
                builder.UseSetting(settings + "ReadEnabled", "true");
                builder.UseSetting(settings + "DecisionsEnabled", "true");
                builder.UseSetting(settings + "DirectProofEnabled", "true");
                builder.UseSetting(settings + "RegistryOrigin", "http://127.0.0.1:5101/");
                builder.UseSetting(settings + "RegistryToken", registryToken);
            }
            builder.UseSetting("AccountCenter:PersonalOrganizations:ReadEnabled", "true");
            builder.UseSetting("AccountCenter:PersonalOrganizations:RegistryOrigin", "http://127.0.0.1:5101/");
            builder.UseSetting("AccountCenter:PersonalOrganizations:RegistryToken", registryToken);
            builder.ConfigureLogging(log => log.ClearProviders());
            builder.ConfigureServices(services =>
            {
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                services.ConfigureAll<HttpClientFactoryOptions>(options => options.HttpMessageHandlerBuilderActions.Add(
                    http => http.AdditionalHandlers.Add(new WebTransport(auth, registry, subject, registryToken))));
            });
        });
    }

    private sealed partial class PersonalBrowser(HttpClient me, HttpClient issuer, string subject)
    {
        internal async Task Enter(SignIn? signIn, bool canManage)
        {
            using var challenge = await me.GetAsync("/me/login?continue=1&returnUrl=%2Fme%2Forganizations");
            Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
            var address = challenge.Headers.Location!;
            Assert.True(address.GetLeftPart(UriPartial.Path) ==
                new Uri(new Uri(Center.Issuer), PandaAuthEndpoints.Authorization).AbsoluteUri);
            var query = QueryHelpers.ParseQuery(address.Query);
            Assert.Equal(Web, query["client_id"].ToString());
            Assert.Equal(WebCallback.AbsoluteUri, query["redirect_uri"].ToString());
            Assert.Equal(CodeChallengeMethods.Sha256, query["code_challenge_method"].ToString());

            // The shared ingress rewrites only the issuer's exact authorize route to the Account host.
            using var redirect = await issuer.GetAsync(address.PathAndQuery);
            Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
            var target = signIn is null ? redirect.Headers.Location! : await signIn.Complete(issuer, redirect.Headers.Location!);
            Assert.True(target.IsAbsoluteUri && target.GetLeftPart(UriPartial.Path) == WebCallback.AbsoluteUri);
            Assert.True(QueryHelpers.ParseQuery(target.Query)["state"] == query["state"]);
            using var callback = await me.GetAsync(target);
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
            Assert.True(callback.Headers.Location?.OriginalString == "/me/organizations");
            using var session = await me.GetAsync(Session);
            Assert.Equal(HttpStatusCode.OK, session.StatusCode);
            var profile = await session.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(subject, profile.GetProperty("subject").GetString());
            Assert.True(profile.GetProperty("personalOrganizationsEnabled").GetBoolean());
            using var wrong = await me.GetAsync(Personal);
            Assert.Equal(HttpStatusCode.Conflict, wrong.StatusCode);
            using var request = new HttpRequestMessage(HttpMethod.Get, Personal);
            request.Headers.Add("X-Expected-Subject", subject);
            using var response = await me.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var relation = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("ready", relation.GetProperty("management").GetString());
            var membership = Assert.Single(relation.GetProperty("memberships").EnumerateArray());
            Assert.Equal(Organization, membership.GetProperty("orgId").GetGuid());
            Assert.Equal("active", membership.GetProperty("state").GetString());
            Assert.Equal(canManage, membership.GetProperty("canManage").GetBoolean());
        }

        internal async Task Expired()
        {
            using var response = await me.GetAsync(Session);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        internal async Task SignOut()
        {
            using var missing = await me.PostAsync("/me/api/logout", null);
            Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
            var csrf = await me.GetFromJsonAsync<JsonElement>("/me/api/antiforgery");
            using var request = new HttpRequestMessage(HttpMethod.Post, "/me/api/logout");
            request.Headers.Add("X-XSRF-Token", csrf.GetProperty("token").GetString());
            using var response = await me.SendAsync(request);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            var logout = response.Headers.Location!;
            Assert.True(logout.GetLeftPart(UriPartial.Path) ==
                new Uri(new Uri(Center.Issuer), PandaAuthEndpoints.Logout).AbsoluteUri);
            var query = QueryHelpers.ParseQuery(logout.Query);
            Assert.Equal(WebLogout.AbsoluteUri, query["post_logout_redirect_uri"].ToString());
            await Expired();
        }
    }
}
