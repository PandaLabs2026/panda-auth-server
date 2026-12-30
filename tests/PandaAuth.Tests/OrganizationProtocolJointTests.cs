extern alias OrgHost;

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using PandaAuth.Server.Features.Authorization;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;
using Center = OrgHost::OrganizationHost;

namespace PandaAuth.Tests;

// In-memory transports and persistence, a synthetic user and a synthetic Registry.
// Exercise the actual authorize, token, UserInfo and logout handlers, including discovery.
public sealed partial class OrganizationProtocolJointTests
{
    private static readonly Uri Account = new(new Uri(OrganizationClient.Callback), "/");
    private static readonly Guid Organization = Guid.Parse("22050000-0000-0000-0000-000000000021");
    private static readonly string Target = $"/org/{Organization:D}/profile";
    private static readonly string Detail = $"/org/api/organizations/{Organization:D}";

    private static WebApplicationBuilder Builder()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", ContentRootPath = AppContext.BaseDirectory
        });
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddInMemoryCollection();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        return builder;
    }

    // Check the in-process issuer before starting a dependent browser flow. The client
    // still has to discover the issuer and fetch the signing keys with its own timeout.
    private static async Task CheckDiscovery(TestServer issuer)
    {
        using var client = issuer.CreateClient();
        client.BaseAddress = new Uri(Center.Issuer);
        using var response = await client.GetAsync("/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(Center.Issuer, document.GetProperty("issuer").GetString());
        Assert.Equal(Center.Issuer + "connect/authorize", document.GetProperty("authorization_endpoint").GetString());
        var address = new Uri(document.GetProperty("jwks_uri").GetString()!);
        Assert.Equal(Center.Issuer, address.GetLeftPart(UriPartial.Authority) + "/");
        using var keys = await client.GetAsync(address);
        Assert.Equal(HttpStatusCode.OK, keys.StatusCode);
        Assert.True((await keys.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("keys").GetArrayLength() > 0);
    }

    private static WebApplication Issuer(LoginClock clock, bool actions, bool? console = null, bool registered = false)
    {
        var builder = Builder();
        builder.Configuration["Auth:Issuer"] = Center.Issuer;
        if (console is bool project)
        {
            builder.Configuration["Auth:EmailLogin:CloudConsoleWebEnabled"] = "true";
            builder.Configuration[OrganizationOperator.Enabled] = project.ToString();
            builder.Configuration["Auth:Organization:RegisteredProof"] = registered.ToString();
        }
        builder.Configuration["Auth:EmailLogin:AccountWebEnabled"] = "true";
        builder.Configuration[LoginSessionService.AccountSsoKey] = "true";
        builder.Configuration[AccountAdmission.UnifiedConfigurationKey] = "true";
        builder.Configuration[PandaAuthSessionApi.SharedLogoutEnabled] = "true";
        var options = new AuthOptions { LoginMfa = { Enabled = true } };
        TestUserStoreHost.Configure(builder.Services, options, clock: clock);
        builder.Services.AddSingleton(new TotpSecretProtector(RandomNumberGenerator.GetBytes(32), "fixture"));
        builder.Services.AddScoped<TotpFactorService>();
        builder.Services.AddScoped<MfaService>();
        builder.Services.AddSingleton<TenantRedirectPolicy>();
        builder.Services.AddControllersWithViews().AddApplicationPart(typeof(AuthorizationController).Assembly);
        builder.Services.AddTransient<IStartupFilter, UserinfoHeadersStartupFilter>();
        builder.Services.AddOpenIddict().AddServer(options =>
        {
            if (console.HasValue) options.RegisterScopes(ConsoleScopes);
            if (registered) options.RegisterScopes("account.organizations.preview.read");
            options.SetIssuer(new Uri(Center.Issuer))
                .AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange()
                .AllowClientCredentialsFlow().AllowRefreshTokenFlow()
                .SetRevocationEndpointUris(PandaAuthEndpoints.Revocation)
                .SetAuthorizationEndpointUris(PandaAuthEndpoints.Authorization)
                .SetTokenEndpointUris(PandaAuthEndpoints.Token)
                .SetUserInfoEndpointUris(PandaAuthEndpoints.Userinfo)
                .SetEndSessionEndpointUris(PandaAuthEndpoints.Logout)
                .SetJsonWebKeySetEndpointUris(PandaAuthEndpoints.JsonWebKeySet)
                .RegisterScopes(OpenIddictConstants.Scopes.OpenId, OpenIddictConstants.Scopes.Profile,
                    OpenIddictConstants.Scopes.Email, OpenIddictConstants.Scopes.Roles,
                    OpenIddictConstants.Scopes.OfflineAccess, PandaAuthSessionApi.Scope)
                .AddEphemeralSigningKey().AddEphemeralEncryptionKey();
            options.AddEventHandler<OpenIddictServerEvents.ProcessAuthenticationContext>(handler =>
                handler.UseScopedHandler<RejectRevokedSsoSession>().SetOrder(int.MaxValue));
            options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(handler =>
                handler.UseSingletonHandler<PublicRegistrationIdentityTokenHandler>()
                    .SetOrder(OpenIddictServerHandlers.PrepareIdentityTokenPrincipal.Descriptor.Order + 1));
            options.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough()
                .EnableUserInfoEndpointPassthrough().EnableEndSessionEndpointPassthrough();
        }).AddValidation(options =>
        {
            options.UseLocalServer();
            options.UseAspNetCore();
            options.EnableTokenEntryValidation();
            options.AddEventHandler<OpenIddict.Validation.OpenIddictValidationEvents.ProcessAuthenticationContext>(handler =>
                handler.UseScopedHandler<RejectRevokedSsoBearer>().SetOrder(int.MaxValue));
        });
        builder.Services.AddAuthorization(options =>
            options.AddPolicy(SessionStateAuthorization.PolicyName, policy =>
                policy.RequireAssertion(context => SessionStateAuthorization.HasAudienceAndScope(context.User))));
        if (actions) AddHostedProof(builder);
        var app = builder.Build();
        app.UseAuthentication();
        if (actions) BindHostedProof(app);
        app.UseAuthorization();
        app.MapControllers();
        return app;
    }

    // Separate TOTP steps for the two logins without sleeping or clearing the replay marker.
    private sealed class LoginClock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UtcNow.AddMinutes(-1);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static async Task Enroll(IServiceProvider services, PandaUser user, byte[] secret, DateTimeOffset now)
    {
        var id = Guid.NewGuid();
        var key = services.GetRequiredService<TotpSecretProtector>().Protect(user.Id, id, secret);
        var db = services.GetRequiredService<PandaAuthDbContext>();
        db.TotpFactors.Add(new MfaTotpFactor
        {
            Id = id, UserId = user.Id, ConfirmedAt = now, CreatedAt = now,
            KeyVersion = key.KeyVersion, Nonce = key.Nonce, Ciphertext = key.Ciphertext, Tag = key.Tag
        });
        await db.SaveChangesAsync();
    }

    private sealed class SignIn(string email, string password, byte[] secret, LoginClock clock)
    {
        private static string Hidden(string html, string name)
        {
            var field = Regex.Match(html, $"name=\"{name}\"[^>]*value=\"([^\"]+)\"", RegexOptions.None, TimeSpan.FromSeconds(1));
            Assert.True(field.Success, "Required form field is missing.");
            return WebUtility.HtmlDecode(field.Groups[1].Value);
        }

        internal object Confirmation(HostedOperationContext operation) =>
            new { operation, currentPassword = password, totpCode = TestGrants.TotpCode(secret, clock.GetUtcNow()) };

        internal async Task<Uri> Complete(HttpClient auth, Uri location)
        {
            Assert.True(new Uri(Account, location).AbsolutePath == "/account/login");
            using var page = await auth.GetAsync(location);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            var html = await page.Content.ReadAsStringAsync();
            const string csrf = "__RequestVerificationToken";
            Assert.True(html.Contains("action=\"/login?flow=email\"", StringComparison.Ordinal),
                "Expected Account email form.");
            // The real ingress maps /login?flow=email to this issuer endpoint.
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [csrf] = Hidden(html, csrf), ["Continuation"] = Hidden(html, "Continuation"),
                ["UserName"] = email, ["Password"] = password
            });
            using var login = await auth.PostAsync("/account/login/email", form);
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            Assert.True(new Uri(Account, login.Headers.Location!).AbsolutePath == "/account/mfa/challenge");
            using var challenge = await auth.GetAsync(login.Headers.Location);
            Assert.Equal(HttpStatusCode.OK, challenge.StatusCode);
            using var proof = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [csrf] = Hidden(await challenge.Content.ReadAsStringAsync(), csrf),
                ["Code"] = TestGrants.TotpCode(secret, clock.GetUtcNow())
            });
            using var verified = await auth.PostAsync("/account/mfa/challenge/totp", proof);
            Assert.Equal(HttpStatusCode.Redirect, verified.StatusCode);
            Assert.True(new Uri(Account, verified.Headers.Location!).AbsolutePath == PandaAuthEndpoints.Authorization);
            using var redirect = await auth.GetAsync(verified.Headers.Location);
            Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
            return redirect.Headers.Location!;
        }
    }

    private sealed class Availability
    {
        internal bool FailUserInfo;
        internal bool FailLogout;
        internal bool LoseLogoutReceipt;
    }

    // The SDK accepts a direct transport only. No retry, redirect or network fallback.
    private sealed class Backchannel(TestServer issuer, Availability health) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker transport = new(issuer.CreateHandler());

        protected override void Dispose(bool disposing)
        {
            if (disposing) transport.Dispose();
            base.Dispose(disposing);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(new Uri(Center.Issuer).GetLeftPart(UriPartial.Authority),
                request.RequestUri!.GetLeftPart(UriPartial.Authority));
            var path = request.RequestUri.AbsolutePath;
            if (path == PandaAuthEndpoints.Userinfo && health.FailUserInfo ||
                path == PandaAuthEndpoints.Logout && health.FailLogout)
                throw new HttpRequestException("Synthetic interruption");
            var response = await transport.SendAsync(request, ct);
            if (path == PandaAuthEndpoints.Logout && health.LoseLogoutReceipt &&
                response.Headers.Contains("X-Panda-Sso-Revoked"))
            {
                response.Dispose();
                health.LoseLogoutReceipt = false;
                throw new HttpRequestException("Synthetic lost logout acknowledgement");
            }
            return response;
        }
    }

    private sealed class Registry(string subject, TimeProvider clock) : HttpMessageHandler
    {
        internal int Writes;
        internal int Reads;
        internal bool Withdrawn;
        internal PersonalAnswer? Answer;
        internal SalesAnswer? Sales;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(subject, Assert.Single(request.Headers.GetValues("X-Account-Subject")));
            Assert.Equal(Center.Issuer, Assert.Single(request.Headers.GetValues("X-Account-Issuer")));
            Assert.False(request.Headers.Contains("Cookie"));
            if (Answer is not null) return await Answer.Respond(request, subject, ct);
            var path = "/v1/registry/self/organizations/" + Organization.ToString("D");
            if (request.Method == HttpMethod.Get)
            {
                Assert.Equal(path, request.RequestUri!.AbsolutePath);
                Reads++;
                return Withdrawn ? new HttpResponseMessage(HttpStatusCode.NotFound) : new HttpResponseMessage
                {
                    Content = JsonContent.Create(new { orgId = Organization, role = "owner", name = "Fixture", revision = 1, state = "active" })
                };
            }
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(path + "/profile", request.RequestUri!.AbsolutePath);
            Assert.True(long.TryParse(Assert.Single(request.Headers.GetValues("X-Account-Mfa-At")), out var time));
            Assert.InRange(clock.GetUtcNow().ToUnixTimeSeconds() - time, 0, 300);
            var body = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
            var id = body.GetProperty("requestId").GetGuid();
            Assert.NotEqual(Guid.Empty, id);
            Writes++;
            return new HttpResponseMessage
            {
                Content = JsonContent.Create(new { orgId = Organization, requestId = id, revision = 1, profileRevision = 2 })
            };
        }
    }

    private sealed record Ticket(string Revision, string CsrfToken, bool Shared);

    private sealed class Browser(HttpClient center, HttpClient auth)
    {
        private readonly CookieContainer cookies = new();

        internal async Task<HttpResponseMessage> Send(string path, Ticket? ticket = null,
            bool write = false, bool includeProof = true, Dictionary<string, string>? form = null)
        {
            var uri = new Uri(Account, path);
            Assert.Equal(Account.Host, uri.Host);
            using var request = new HttpRequestMessage(write ? HttpMethod.Post : HttpMethod.Get, uri);
            request.Headers.TryAddWithoutValidation("Cookie", cookies.GetCookieHeader(uri));
            if (uri.AbsolutePath == new Uri(OrganizationClient.Callback).AbsolutePath)
                request.Headers.Add("Sec-Fetch-Mode", "navigate");
            if (ticket is not null) request.Headers.Add("X-Session-Revision", ticket.Revision);
            if (write)
            {
                request.Headers.Add("Origin", Account.GetLeftPart(UriPartial.Authority));
                if (form is not null) request.Content = new FormUrlEncodedContent(form);
                else if (includeProof) request.Headers.Add("X-CSRF-Token", ticket!.CsrfToken);
                if (path == Detail + "/profile")
                    request.Content = JsonContent.Create(new
                    {
                        requestId = Guid.NewGuid(), revision = 1, profileRevision = 1,
                        name = "New synthetic name", contactEmail = (string?)null
                    });
            }
            var response = await center.SendAsync(request);
            if (response.Headers.TryGetValues("Set-Cookie", out var headers))
                foreach (var value in headers) cookies.SetCookies(uri, value);
            return response;
        }

        private async Task<Uri> Challenge()
        {
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            using var challenge = await Send("/org/login?returnUrl=" + Uri.EscapeDataString(Target));
            if (challenge.StatusCode == HttpStatusCode.InternalServerError)
            {
                // Never emit the development exception page, request headers or session data.
                var body = await challenge.Content.ReadAsStringAsync();
                var types = Regex.Matches(body, @"\b(?:IDX[0-9]{5}|[A-Za-z]{1,48}Exception)\b",
                        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))
                    .Select(match => match.Value).Distinct().Take(6);
                var elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(started);
                Assert.Fail($"Login challenge 500 after {elapsed.TotalSeconds:F1}s ({string.Join(", ", types)})");
            }
            Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
            var address = challenge.Headers.Location!;
            VerifyChallenge(address);
            return address;
        }

        private static void VerifyChallenge(Uri address)
        {
            Assert.True(address.GetLeftPart(UriPartial.Path) == new Uri(Account, PandaAuthEndpoints.Authorization).AbsoluteUri);
            var query = QueryHelpers.ParseQuery(address.Query);
            Assert.Equal(OrganizationClient.Id, query["client_id"].ToString());
            Assert.Equal(OrganizationClient.Callback, query["redirect_uri"].ToString());
            Assert.Equal(OpenIddictConstants.CodeChallengeMethods.Sha256, query["code_challenge_method"].ToString());
            Assert.True(OrganizationClient.ExactScopes(query["scope"].ToString().Split(' ')));
            Assert.False(query.ContainsKey("client_secret"));
        }

        internal Browser SeparateJar() => new(center, auth);

        internal async Task<Uri> Renew(Ticket expired)
        {
            const string path = "/org/reauthenticate";
            var form = new Dictionary<string, string> { ["revision"] = expired.Revision, ["returnUrl"] = Target };
            using var missing = await Send(path, write: true, form: form);
            Assert.Equal(HttpStatusCode.Forbidden, missing.StatusCode);
            form["__RequestVerificationToken"] = expired.CsrfToken;
            form["revision"] = "old";
            using var stale = await Send(path, write: true, form: form);
            Assert.Equal(HttpStatusCode.BadRequest, stale.StatusCode);
            form["revision"] = expired.Revision;
            form["returnUrl"] = "/me/organizations";
            using var invalid = await Send(path, write: true, form: form);
            Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
            form["returnUrl"] = Target;
            using var start = await Send(path, write: true, form: form);
            Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
            var address = start.Headers.Location!;
            VerifyChallenge(address);
            Assert.Equal("login", QueryHelpers.ParseQuery(address.Query)["prompt"].ToString());
            using var replay = await Send(path, write: true, form: form);
            Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
            return address;
        }

        internal async Task RejectWrongAddressAndCancel()
        {
            var address = await Challenge();
            var query = QueryHelpers.ParseQuery(address.Query);
            query["redirect_uri"] = OrganizationClient.Callback + "/";
            using var bad = await auth.GetAsync(address.AbsolutePath +
                Microsoft.AspNetCore.Http.QueryString.Create(query).ToUriComponent());
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
            Assert.Null(bad.Headers.Location);
            var cancel = QueryHelpers.AddQueryString(new Uri(OrganizationClient.Callback).AbsolutePath,
                new Dictionary<string, string?> { ["state"] = query["state"].ToString(),
                    ["error"] = "access_denied", ["error_description"] = "synthetic-cancellation" });
            await Interrupted(cancel);
        }

        internal async Task Interrupted(string path)
        {
            using var failed = await Send(path);
            Assert.Equal(HttpStatusCode.Unauthorized, failed.StatusCode);
            Assert.Null(failed.Headers.Location);
            Assert.True(failed.Headers.CacheControl?.NoStore);
            var html = await failed.Content.ReadAsStringAsync();
            Assert.Contains("href=\"/me/organizations\"", html, StringComparison.Ordinal);
            Assert.DoesNotContain("synthetic-cancellation", html, StringComparison.Ordinal);
            Assert.DoesNotContain(Target, html, StringComparison.Ordinal);
            using var session = await Send("/org/api/session");
            Assert.Equal(HttpStatusCode.Unauthorized, session.StatusCode);
        }

        internal async Task<Uri> Authorize(SignIn? signIn, Uri? challenge = null)
        {
            var address = challenge ?? await Challenge();
            var query = QueryHelpers.ParseQuery(address.Query);
            using var redirect = await auth.GetAsync(address);
            Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
            var result = signIn is null ? redirect.Headers.Location! : await signIn.Complete(auth, redirect.Headers.Location!);
            Assert.True(result.IsAbsoluteUri && result.GetLeftPart(UriPartial.Path) == OrganizationClient.Callback);
            var returned = QueryHelpers.ParseQuery(result.Query);
            Assert.True(returned["state"] == query["state"] && !string.IsNullOrEmpty(returned["code"]));
            return result;
        }

        internal async Task<Ticket> Enter(SignIn? signIn = null, Uri? challenge = null)
        {
            var redirect = await Authorize(signIn, challenge);
            using var reply = await Send(redirect.PathAndQuery);
            Assert.Equal(HttpStatusCode.Redirect, reply.StatusCode);
            Assert.Equal(Target, reply.Headers.Location?.OriginalString);
            using var session = await Send("/org/api/session");
            Assert.Equal(HttpStatusCode.OK, session.StatusCode);
            var ticket = await session.Content.ReadFromJsonAsync<Ticket>();
            Assert.True(ticket is { Shared: true, Revision.Length: > 0, CsrfToken.Length: > 0 });
            return ticket;
        }
    }

    private sealed record Scenario(Browser First, SignIn Login,
        LoginClock Clock, Registry Registry, Availability Health, PersonalBrowser Personal);

    private static async Task WithHosts(Func<Scenario, Task> run, PersonalAnswer? answer = null,
        SalesAnswer? sales = null)
    {
        var clock = new LoginClock();
        var secret = RandomNumberGenerator.GetBytes(20);
        var password = "Ax!7" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await using var issuer = Issuer(clock, answer is not null || sales is not null);
        Assert.IsType<TestServer>(issuer.Services.GetRequiredService<IServer>());
        await issuer.StartAsync();
        await CheckDiscovery(issuer.GetTestServer());
        static string Secret() => Convert.ToHexString(RandomNumberGenerator.GetBytes(48));
        var credential = Secret();
        var webSecret = Secret();
        var stateSecret = Secret();
        var user = new PandaUser { Audience = AccountAudience.Public, UserName = "member",
            Email = "member@example.test", EmailConfirmed = true };
        using (var scope = issuer.Services.CreateScope())
        {
            var services = scope.ServiceProvider;
            Assert.True((await services.GetRequiredService<UserService>().CreateAsync(user, password)).Succeeded);
            await Enroll(services, user, secret, clock.Now);
            await services.GetRequiredService<IOpenIddictApplicationManager>()
                .CreateAsync(OrganizationClient.Descriptor(credential));
            await RegisterWeb(services, webSecret, stateSecret);
            if (sales is not null) await sales.Register(services, issuer.GetTestServer());
        }

        var builder = Builder();
        builder.Configuration["Registry:Port"] = "5101";
        builder.Configuration["Registry:Token"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var health = new Availability();
        Center.ConfigureJoint(builder, credential, () => new Backchannel(issuer.GetTestServer(), health));
        builder.Services.AddSingleton<TimeProvider>(clock);
        using var registry = new Registry(user.Id, clock) { Answer = answer, Sales = sales, Withdrawn = answer is not null };
        builder.Services.AddHttpClient("registry").ConfigurePrimaryHttpMessageHandler(() => registry);
        await using var site = Center.Build(builder);
        Assert.IsType<TestServer>(site.Services.GetRequiredService<IServer>());
        await site.StartAsync();
        using var issuerClient = new HttpClient(new CookieContainerHandler
        {
            InnerHandler = issuer.GetTestServer().CreateHandler()
        }) { BaseAddress = Account };
        using var siteClient = site.GetTestClient();
        using var backchannel = new HttpMessageInvoker(issuer.GetTestServer().CreateHandler());
        await using var web = WebHost(backchannel, registry, user.Id, webSecret, stateSecret, Secret());
        Assert.IsType<TestServer>(web.Services.GetRequiredService<IServer>());
        using var me = new HttpClient(new CookieContainerHandler
        {
            InnerHandler = web.Server.CreateHandler()
        }) { BaseAddress = Account };
        var personal = new PersonalBrowser(me, issuerClient, user.Id);
        var first = new Browser(siteClient, issuerClient);
        var signedIn = new SignIn(user.Email!, password, secret, clock);
        await run(new Scenario(first, signedIn, clock, registry, health, personal));
    }

    [Fact]
    public Task Expired_mfa_requires_a_fresh_login_and_an_explicit_new_write() =>
        WithHosts(async scenario =>
        {
            var (first, signedIn, clock, registry, _, _) = scenario;
            var ticket = await first.Enter(signedIn);
            var write = Detail + "/profile";
            using var detail = await first.Send(Detail, ticket);
            Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
            clock.Now = clock.Now.AddMinutes(6);
            using var expired = await first.Send(write, ticket, true);
            Assert.Equal((HttpStatusCode)428, expired.StatusCode);
            Assert.Equal(0, registry.Writes);

            var address = await first.Renew(ticket);
            using var missing = await first.Send("/org/api/session");
            Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
            var current = await first.Enter(signedIn, address);
            Assert.False(ticket.Revision == current.Revision);
            using var stale = await first.Send(write, ticket, true);
            Assert.Equal(HttpStatusCode.Unauthorized, stale.StatusCode);
            Assert.Equal(0, registry.Writes);
            using var confirmed = await first.Send(write, current, true);
            Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
            Assert.Equal(1, registry.Writes);
        });

    [Fact]
    public Task Code_exchange_online_checks_logout_and_new_login_remain_bound_to_one_session() =>
        WithHosts(CheckSharedSession);

    private static async Task CheckSharedSession(Scenario scenario)
    {
        var (first, signedIn, clock, registry, health, personal) = scenario;
        var other = first.SeparateJar();
        await first.RejectWrongAddressAndCancel();
        await personal.Enter(signedIn, canManage: true);
        var ticket = await first.Enter();
        var sibling = await other.Enter();
        Assert.False(ticket.Revision == sibling.Revision);
        Assert.Equal(HttpStatusCode.OK, (await first.Send(Detail, ticket)).StatusCode);
        var write = Detail + "/profile";
        Assert.Equal(HttpStatusCode.Forbidden, (await first.Send(write, ticket, true, false)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await first.Send(write, sibling, true)).StatusCode);
        health.FailUserInfo = true;
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await first.Send(write, ticket, true)).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await first.Send(Detail, ticket)).StatusCode);
        health.FailUserInfo = false;
        Assert.Equal(1, registry.Reads);
        Assert.Equal(0, registry.Writes);
        Assert.Equal(HttpStatusCode.OK, (await first.Send(write, ticket, true)).StatusCode);
        Assert.Equal(1, registry.Writes);

        // A different cookie jar cannot redeem the code. Its original flow must also fail after SSO logout.
        var pending = first.SeparateJar();
        var callback = await pending.Authorize(null);
        await first.SeparateJar().Interrupted(callback.PathAndQuery);
        health.FailLogout = true;
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await first.Send("/org/logout", ticket, true)).StatusCode);
        health.FailLogout = false;
        Assert.Equal(HttpStatusCode.OK, (await first.Send("/org/api/session")).StatusCode);

        // The second server ticket is still present when the first device signs out.
        Assert.Equal(HttpStatusCode.Forbidden, (await first.Send("/org/logout", ticket, true, false)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await other.Send(Detail, sibling)).StatusCode);
        health.LoseLogoutReceipt = true;
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await first.Send("/org/logout", ticket, true)).StatusCode);
        Assert.False(health.LoseLogoutReceipt);
        await pending.Interrupted(callback.PathAndQuery);
        await personal.Expired();
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.Send(write, sibling, true)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await first.Send("/org/logout", ticket, true)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await first.Send("/org/api/session")).StatusCode);
        Assert.Equal(1, registry.Writes);
        registry.Withdrawn = true;
        clock.Now = DateTimeOffset.UtcNow;
        var fresh = await first.Enter(signedIn);
        Assert.False(ticket.Revision == fresh.Revision);
        Assert.Equal(HttpStatusCode.Unauthorized, (await first.Send(Detail, ticket)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await first.Send(Detail, fresh)).StatusCode);
        Assert.Equal(3, registry.Reads);
        await personal.Enter(null, canManage: false);
        await personal.SignOut();
        Assert.Equal(HttpStatusCode.Unauthorized, (await first.Send(write, fresh, true)).StatusCode);
        Assert.Equal(1, registry.Writes);
    }
}
