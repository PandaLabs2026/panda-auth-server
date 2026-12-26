using PandaAuth.Server.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Antiforgery;
using System.Security.Claims;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedAdminActionTests
{
    private const string Secret = "ccccccccccccccccccccccccccccccccccccccccccc";

    [Fact]
    public async Task WorkspaceConfirmationRequiresOriginalEmailSessionAndUnchangedGrant()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config["IdentityWorkspace:ActionChannelSecret"] = Secret;
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        config["Auth:ApplicationGrants:AdminShell"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = "true";
        using var host = TestUserStoreHost.Create(configuration: config);
        var users = host.GetRequiredService<UserService>();
        var actor = new PandaUser { EmailConfirmed = true, Email = "actor@example.test", UserName = "actor" };
        Assert.True((await users.CreateAsync(actor)).Succeeded);
        await host.GetRequiredService<RoleService>().CreateAsync(new PandaRole { Name = PandaAuthRoles.Admin });
        Assert.True((await users.AddToRoleAsync(actor, PandaAuthRoles.Admin)).Succeeded);
        var store = host.GetRequiredService<ApplicationGrantStore>();
        await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 0, "operator", default);
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        DefaultHttpContext Browser(IServiceProvider services)
        {
            var context = new DefaultHttpContext { RequestServices = services };
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("localhost");
            return context;
        }
        async Task<string> Login()
        {
            using var issue = host.CreateScope();
            var context = Browser(issue.ServiceProvider);
            await issue.ServiceProvider.GetRequiredService<LoginSessionService>().SignInAsync(
                context, actor, false, AccountAudience.Public, emailLogin: true);
            return context.Response.Headers.SetCookie.Single()!.Split(';')[0];
        }
        var cookie = await Login();
        using var scope = host.CreateScope();
        var browser = Browser(scope.ServiceProvider);
        browser.Request.Headers.Cookie = cookie;
        var login = await browser.AuthenticateAsync(LoginSessionService.PublicScheme);
        var sid = login.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId)!;
        var bearer = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.Id),
            new Claim(PandaAuthClaims.SsoSessionId, sid)], "test"));
        var request = new HostedAdminActionRequest(MfaOperations.AdminUpdateRoles, "target",
            ["reader"], new string('A', 64), new string('b', 43));
        Assert.Null(tickets.Freeze(bearer, request));
        var gate = host.GetRequiredService<ApplicationGrantValidation>();
        Assert.True(await gate.ValidateAsync(actor.Id, PandaAuthAdminApi.ClientId, null, bearer, default, workspace: true));
        var action = Assert.IsType<HostedAdminAction>(tickets.Freeze(bearer, request));
        var ticket = tickets.Seal(action with { Id = Guid.NewGuid() });
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.AccountAdmin, false, 1));
        config["IdentityWorkspace:GrantActionsOnly"] = "true";
        Assert.True(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.AccountAdmin, false, 1));
        config["Auth:Issuer"] = "https://auth.pandacloud.cc/";
        config["Auth:EmailLogin:CloudConsoleWebEnabled"] = "true";
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.CloudConsole, true, 0));
        config["Auth:ApplicationGrants:ManageCloudConsole"] = "true";
        Assert.True(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.CloudConsole, true, 0));
        config["Auth:EmailLogin:PandaMadeAdminEnabled"] = "true";
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.PandaMadeAdmin, true, 0));
        config["Auth:ApplicationGrants:ManagePandaMadeAdmin"] = "true";
        Assert.True(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.PandaMadeAdmin, true, 0));
        config["Auth:Issuer"] = "https://tenant.example.test/";
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.PandaMadeAdmin, true, 0));
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.CloudConsole, true, 0));
        Assert.Null(tickets.ReadForWorkspace(bearer, ticket));
        Assert.Null(tickets.Freeze(bearer, request));
        config["IdentityWorkspace:GrantMigrationOnly"] = "true";
        Assert.False(AdminUsersController.CanChangeGrant(config, bearer, "target", ApplicationGrant.AccountAdmin, true, 0));
        config["IdentityWorkspace:GrantActionsOnly"] = "false";
        config["IdentityWorkspace:GrantMigrationOnly"] = "false";
        async Task<IActionResult> Details(string session)
        {
            using var check = host.CreateScope();
            var context = Browser(check.ServiceProvider);
            context.Request.Headers.Cookie = session;
            context.Request.Headers["X-Panda-Admin-Action"] = ticket;
            var controller = new HostedAdminActionController(tickets, null!, null!, users, null!, null!,
                check.ServiceProvider.GetRequiredService<IAntiforgery>()) { ControllerContext = new() { HttpContext = context } };
            return await controller.Details();
        }
        Assert.IsType<OkObjectResult>(await Details(cookie));
        Assert.IsType<UnauthorizedResult>(await Details(await Login()));
        await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, false, 1, "operator", default);
        await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 2, "operator", default);
        Assert.IsType<UnauthorizedResult>(await Details(cookie));
        bearer.SetClaim(ApplicationGrantValidation.VersionClaim, null as string);
        Assert.True(await gate.ValidateAsync(actor.Id, PandaAuthAdminApi.ClientId, null, bearer, default, workspace: true));
        Assert.Null(tickets.ReadForWorkspace(bearer, ticket));
    }

    [Fact]
    public void FreezeTheActionAndBindDisclosureToTheIssuerSession()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
        }).Build();
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        var session = Guid.NewGuid().ToString("N");
        ClaimsPrincipal Principal(string claim, string subject, string sid) =>
            new(new ClaimsIdentity([new(claim, subject), new(PandaAuthClaims.SsoSessionId, sid)], "fixture"));
        var bearer = Principal("sub", "operator", session);
        var browser = Principal(ClaimTypes.NameIdentifier, "operator", session);
        var request = new HostedAdminActionRequest(MfaOperations.AdminUpdateRoles, "target",
            ["reader", "editor"], new string('A', 64), new string('b', 43));
        var prepared = Assert.IsType<HostedAdminAction>(tickets.Freeze(bearer, request));
        var ticket = tickets.Seal(prepared with { Id = Guid.NewGuid() });
        request.Roles![0] = "administrator";

        var frozen = Assert.IsType<HostedAdminAction>(tickets.Read(browser, ticket));
        Assert.Equal(new[] { "editor", "reader" }, frozen.Roles);
        Assert.Equal(request.TargetId, frozen.TargetId);
        Assert.Equal(request.ShellSession, frozen.ShellSession);
        Assert.Equal("editor,reader", frozen.GrantParameters!["roles"]);
        Assert.Equal(frozen.Id, tickets.ReadForWorkspace(bearer, ticket)?.Id);
        Assert.Null(tickets.Read(browser, ticket + "changed"));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "other", session), ticket));
        Assert.Null(tickets.Read(Principal(ClaimTypes.NameIdentifier, "operator", Guid.NewGuid().ToString("N")), ticket));
        Assert.Null(tickets.Freeze(bearer, request with { Roles = ["editor,administrator"] }));
        Assert.Null(tickets.Freeze(bearer, request with { Operation = MfaOperations.AdminRotateSecret }));
        config["IdentityWorkspace:GrantMigrationOnly"] = "true";
        Assert.Null(tickets.Freeze(bearer, request));
        Assert.Null(tickets.Freeze(bearer, request with { Operation = MfaOperations.AdminRotateSecret, Roles = null }));
        Assert.Null(tickets.Read(browser, ticket));
        Assert.Null(tickets.ReadForWorkspace(bearer, ticket));

        config["IdentityWorkspace:GrantMigrationOnly"] = "false";
        var rotation = request with { Operation = MfaOperations.AdminRotateSecret, Roles = null };
        Assert.NotNull(tickets.Freeze(bearer, rotation));
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Request.Headers["X-Panda-Identity-Workspace"] = Secret;
        Assert.True(tickets.AdmitHostedOperations(context));

        config["IdentityWorkspace:EmailActivationUsers"] = "true";
        Assert.True(tickets.AdmitWorkspace(context));
        Assert.False(tickets.AdmitHostedOperations(context));
        Assert.Null(tickets.Freeze(bearer, request));
        Assert.Null(tickets.Freeze(bearer, rotation));
        Assert.Null(tickets.Read(browser, ticket));
        Assert.Null(tickets.ReadForWorkspace(bearer, ticket));
    }

    [Fact]
    public void SingleAdminTicketIsExclusiveAndBoundToTheCurrentOperator()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config["IdentityWorkspace:ActionChannelSecret"] = Secret;
        config["IdentityWorkspace:GrantMigrationOnly"] = "true";
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        var session = Guid.NewGuid().ToString("N");
        var bearer = new ClaimsPrincipal(new ClaimsIdentity(
            [new("sub", "owner"), new(PandaAuthClaims.SsoSessionId, session)], "fixture"));
        var request = new HostedAdminActionRequest(MfaOperations.AdminMigrateOwnGrants, "owner", null,
            new string('A', 64), new string('b', 43));
        Assert.Null(tickets.Freeze(bearer, request));
        config["IdentityWorkspace:SingleAdminMigration"] = "true";
        Assert.Null(tickets.Freeze(bearer, request with { TargetId = "other" }));
        Assert.Null(tickets.Freeze(bearer, request with { Roles = ["admin"] }));
        Assert.Null(tickets.Freeze(bearer, request with { Operation = MfaOperations.AdminRotateSecret }));
        var action = Assert.IsType<HostedAdminAction>(tickets.Freeze(bearer, request));
        var digest = new string('a', 64);
        var ticket = tickets.Seal(action with { Id = Guid.NewGuid(), MigrationDigest = digest });
        Assert.Equal(digest, tickets.ReadForWorkspace(bearer, ticket)?.MigrationDigest);
        config["IdentityWorkspace:SingleAdminMigration"] = "false";
        Assert.Null(tickets.ReadForWorkspace(bearer, ticket));
    }

    [Fact]
    public async Task RedeemOnlyOnceAndOnlyFromTheOriginalShell()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
        }).Build();
        var tickets = new HostedAdminActionTickets(new EphemeralDataProtectionProvider(), config);
        await using var db = new PandaAuthDbContext(new DbContextOptionsBuilder<PandaAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
        var store = new MfaChallengeStore(db, TimeProvider.System);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Request.Headers["X-Panda-Identity-Workspace"] = Secret;
        context.User = new(new ClaimsIdentity(
            [new("sub", "operator"), new(PandaAuthClaims.SsoSessionId, Guid.NewGuid().ToString("N"))], "fixture"));
        var action = Assert.IsType<HostedAdminAction>(tickets.Freeze(context.User,
            new(MfaOperations.AdminUpdateRoles, "target", ["reader"], new string('A', 64), new string('b', 43))));
        var id = Guid.NewGuid();
        var grant = Guid.NewGuid();
        var confirmation = await store.CreateAsync("admin.hosted.confirmed." + id.ToString("N"),
            "operator", Encoding.ASCII.GetBytes(grant.ToString("N")), TimeSpan.FromMinutes(5), CancellationToken.None);
        var controller = new HostedAdminActionController(tickets, store, null!, null!, null!, null!, null!)
        {
            ControllerContext = new() { HttpContext = context },
        };
        var request = new HostedAdminRedemption(tickets.Seal(action with { Id = id }), confirmation, action.ShellSession);
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(await controller.Redeem(
            request with { ShellSession = new string('B', 64) }, CancellationToken.None)).StatusCode);
        Assert.IsType<OkObjectResult>(await controller.Redeem(request, CancellationToken.None));
        Assert.Equal(409, Assert.IsType<StatusCodeResult>(await controller.Redeem(request, CancellationToken.None)).StatusCode);
    }

    [PostgresTheory]
    [InlineData(false, false, false, false)]
    [InlineData(false, true, false, false)]
    [InlineData(false, true, true, false)]
    [InlineData(false, true, true, true)]
    [InlineData(true, false, false, false)]
    public async Task IssuerLoginAndMfaAuthorizeOneAuditedChange(bool rotation, bool application, bool migration, bool identity)
    {
        var clock = new ProtocolClock();
        var actorId = Guid.NewGuid().ToString("N");
        var target = new PandaUser { UserName = "hosted-role-target", Email = "hosted-role-target@example.test",
            EmailConfirmed = true, Audience = migration ? AccountAudience.Platform : AccountAudience.Public };
        var enforce = application && !migration;
        var callback = application ? new Uri(AccountIdentityCallbackRegistrationCommand.LoginCallback) : null;
        var key = identity ? ApplicationGrant.IdentityAdmin : ApplicationGrant.AccountAdmin;
        var change = application ? new AdminApplicationChange(key, true, 0) : null;
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services =>
            {
                services.AddSingleton<IStartupFilter>(new LoopbackPeer());
                services.AddSingleton<TimeProvider>(clock);
            },
            new Dictionary<string, string>
            {
                ["IdentityWorkspace:ActionChannelSecret"] = Secret,
                [AccountAdmission.UnifiedConfigurationKey] = application.ToString(),
                ["Auth:EmailLogin:AccountAdminEnabled"] = application.ToString(),
                ["IdentityWorkspace:GrantMigrationOnly"] = migration.ToString(),
                ["IdentityWorkspace:GrantActionsOnly"] = enforce.ToString(),
                ["Auth:ApplicationGrants:AdminShell"] = enforce.ToString(),
                [$"Auth:ApplicationGrants:Migration:{key}"] = migration ? target.Id : "",
                ["Auth:ApplicationGrants:Operators"] = actorId,
                [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = enforce.ToString(),
                [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = enforce.ToString(),
            }, userId: actorId);
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        const string clientId = "hosted-rotation-target";
        using (var setup = fixture.Host.Services.CreateScope())
        {
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            if (enforce)
            {
                var store = setup.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
                Assert.NotNull(await store.ChangeAsync(actorId, ApplicationGrant.IdentityAdmin, true, 0, "bootstrap", default));
            }
            var roles = setup.ServiceProvider.GetRequiredService<RoleService>();
            Assert.True((await roles.CreateAsync(new PandaRole { Name = "reader" })).Succeeded);
            Assert.True((await users.CreateAsync(target, fixture.AdminPassword)).Succeeded);
            if (identity) Assert.True((await users.AddToRoleAsync(target, PandaUser.AdminRole)).Succeeded);
        }
        if (rotation) await fixture.RegisterClientAsync(clientId);
        var operation = application ? MfaOperations.AdminSetApplicationGrant : rotation ? MfaOperations.AdminRotateSecret : MfaOperations.AdminUpdateRoles;
        var targetId = rotation ? clientId : target.Id;
        using var browser = fixture.Browser();
        var credentials = await fixture.IssueAsync(browser, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope,
            callbackUri: callback, userName: enforce ? "security-admin@example.test" : "security-admin");
        // The sign-in consumed the first TOTP. Confirm using a later authenticator step.
        clock.Advance();
        using var workspace = fixture.Browser();
        workspace.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.GetProperty("access_token").GetString());
        workspace.DefaultRequestHeaders.Add("X-Panda-Identity-Workspace", Secret);
        var shell = new string('A', 64);
        var state = new string('b', 43);
        using var prepared = await workspace.PostAsJsonAsync("/admin-api/hosted-actions",
            new HostedAdminActionRequest(operation, targetId, rotation || application ? null : ["reader"], shell, state, change));
        Assert.Equal(HttpStatusCode.OK, prepared.StatusCode);
        var ticket = (await prepared.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("ticket").GetString()!;
        browser.DefaultRequestHeaders.Add("X-Panda-Admin-Action", ticket);
        using var details = await browser.GetAsync("/account/security/admin-action/details");
        Assert.Equal(HttpStatusCode.OK, details.StatusCode);
        var action = await details.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(targetId, action.GetProperty("targetId").GetString());
        if (application)
        {
            Assert.Equal(change, action.GetProperty("change").Deserialize<AdminApplicationChange>(JsonSerializerOptions.Web));
            Assert.True(action.GetProperty("passwordRequired").GetBoolean());
        }
        browser.DefaultRequestHeaders.Add("RequestVerificationToken", action.GetProperty("csrf").GetString());
        using var confirmed = await browser.PostAsJsonAsync("/account/security/admin-action/confirm",
            new HostedAdminConfirmation(fixture.CurrentTotpCode(clock.GetUtcNow()), fixture.AdminPassword));
        Assert.True(confirmed.IsSuccessStatusCode, $"Confirmation returned {(int)confirmed.StatusCode}: {await confirmed.Content.ReadAsStringAsync()}");
        var location = new Uri((await confirmed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("location").GetString()!);
        Assert.Equal("https://account.pandacloud.cc/admin/identity/confirm", location.GetLeftPart(UriPartial.Path));
        var fragment = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Fragment.TrimStart('#'));
        Assert.Equal(state, fragment["state"].ToString());
        var redemption = new HostedAdminRedemption(ticket, Guid.ParseExact(fragment["confirmation"].ToString(), "N"), shell);
        using var redeemed = await workspace.PostAsJsonAsync("/admin-api/hosted-actions/redeem", redemption);
        Assert.Equal(HttpStatusCode.OK, redeemed.StatusCode);
        var authorization = await redeemed.Content.ReadFromJsonAsync<JsonElement>();
        var audit = authorization.GetProperty("actionId").GetGuid();
        if (rotation)
        {
            await VerifyHostedRotationAsync(fixture, workspace, browser, authorization, ticket, shell, clientId);
            return;
        }
        var grant = authorization.GetProperty("grantId").GetGuid();
        workspace.DefaultRequestHeaders.Add(MfaOperationGrantGate.GrantHeader, grant.ToString("N"));
        if (application)
        {
            Assert.Equal(change, authorization.GetProperty("change").Deserialize<AdminApplicationChange>(JsonSerializerOptions.Web));
            var path = PandaAuthAdminApi.UserApplicationGrants(target.Id);
            using var applied = await workspace.PutAsJsonAsync(path, change);
            Assert.Equal(HttpStatusCode.OK, applied.StatusCode);
            using var duplicate = await workspace.PostAsJsonAsync("/admin-api/hosted-actions/redeem", redemption);
            Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
            await using var persisted = fixture.Context();
            Assert.True(await persisted.ApplicationGrants.AnyAsync(g => g.UserId == target.Id &&
                g.ApplicationKey == key && g.Enabled && g.Version == 1));
            Assert.Equal(1, await persisted.SecurityEvents.CountAsync(e => e.UserId == target.Id &&
                e.ActorUserId == actorId && e.EventType == "application.granted"));
            return;
        }
        using var updated = await workspace.PutAsJsonAsync($"/admin-api/users/{target.Id}/roles", new { roles = new[] { "reader" } });
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        using var replayed = await workspace.PostAsJsonAsync("/admin-api/hosted-actions/redeem", redemption);
        Assert.Equal(HttpStatusCode.Conflict, replayed.StatusCode);

        await using var db = fixture.Context();
        Assert.Equal(1, await db.AdminAuditLogs.CountAsync(row => row.TargetId == target.Id && row.Action == AdminAuditAction.UserUpdateRoles));
        var confirmation = await db.SecurityEvents.SingleAsync(row => row.TargetId == target.Id && row.EventType == "admin.hosted_action_confirmed");
        Assert.Equal(fixture.UserId, confirmation.ActorUserId);
        Assert.Contains(audit.ToString(), confirmation.Metadata);
    }

    private static async Task VerifyHostedRotationAsync(SecurityProtocolFixture fixture, HttpClient workspace, HttpClient browser,
        JsonElement authorization, string ticket, string shell, string target)
    {
        Assert.False(authorization.TryGetProperty("grantId", out _));
        var request = new HostedAdminRotation(ticket, authorization.GetProperty("rotation").GetString()!, shell);
        using var rotated = await workspace.PostAsJsonAsync("/admin-api/hosted-actions/rotate", request);
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        var output = await rotated.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(output.TryGetProperty("clientSecret", out _));
        var location = new Uri(output.GetProperty("location").GetString()!);
        Assert.Equal("https://auth.pandacloud.cc/account/security/admin-action/rotation", location.GetLeftPart(UriPartial.Path));
        var fragment = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Fragment.TrimStart('#'));
        browser.DefaultRequestHeaders.Add("X-Panda-Admin-Rotation", fragment["result"].ToString());
        using var unauthorized = await workspace.GetAsync("/account/security/admin-action/rotation/details");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        using var details = await browser.GetAsync("/account/security/admin-action/rotation/details");
        Assert.Equal(HttpStatusCode.OK, details.StatusCode);
        browser.DefaultRequestHeaders.Remove("RequestVerificationToken");
        var reveal = await details.Content.ReadFromJsonAsync<JsonElement>();
        browser.DefaultRequestHeaders.Add("RequestVerificationToken", reveal.GetProperty("csrf").GetString());
        using var revealed = await browser.PostAsync("/account/security/admin-action/rotation/reveal", null);
        Assert.Equal(HttpStatusCode.OK, revealed.StatusCode);
        var secret = (await revealed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("clientSecret").GetString()!;
        using var replay = await browser.PostAsync("/account/security/admin-action/rotation/reveal", null);
        Assert.Equal(HttpStatusCode.Conflict, replay.StatusCode);
        using var rerotation = await workspace.PostAsJsonAsync("/admin-api/hosted-actions/rotate", request);
        Assert.Equal(HttpStatusCode.Conflict, rerotation.StatusCode);

        using var scope = fixture.Host.Services.CreateScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var client = (await applications.FindByClientIdAsync(target))!;
        Assert.True(await applications.ValidateClientSecretAsync(client, secret));
        Assert.False(await applications.ValidateClientSecretAsync(client, SecurityProtocolFixture.Secret));
        await using var db = fixture.Context();
        Assert.Equal(1, await db.AdminAuditLogs.CountAsync(row => row.TargetId == target && row.Action == AdminAuditAction.ClientRotateSecret));
    }

    [PostgresFact]
    public Task InlineRoleConfirmationRejectsStaleEventsAndReplays() => RunInlineAsync(null);

    [PostgresTheory]
    [InlineData("logout")]
    [InlineData("regrant")]
    [InlineData("freeze")]
    [InlineData("security-version")]
    [InlineData("totp-expired")]
    [InlineData("preview-expired")]
    public Task InlinePreviewInvalidation(string reason) => RunInlineAsync(reason);

    private static async Task RunInlineAsync(string? reason)
    {
        var clock = new ProtocolClock();
        var reader = new PandaRole { Name = "reader" };
        var target = new PandaUser { Audience = AccountAudience.Public, UserName = "inline-target",
            Email = "inline-target@example.test", EmailConfirmed = true };
        var callback = new Uri(AccountIdentityCallbackRegistrationCommand.LoginCallback);
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.AddSingleton<IStartupFilter>(new LoopbackPeer());
            services.AddSingleton<TimeProvider>(clock);
            services.AddSingleton(new ReviewedRole(reader.Id, "reader", "test-1"));
        }, new Dictionary<string, string>
        {
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:EmailLogin:AccountAdminEnabled"] = "true",
            ["Auth:ApplicationGrants:AdminShell"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        });
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        using var setup = fixture.Host.Services.CreateScope();
        var users = setup.ServiceProvider.GetRequiredService<UserService>();
        var actor = (await users.FindByIdAsync(fixture.UserId))!;
        actor.Audience = AccountAudience.Public;
        Assert.True((await users.UpdateAsync(actor)).Succeeded);
        Assert.True((await users.CreateAsync(target, fixture.AdminPassword)).Succeeded);
        Assert.True((await setup.ServiceProvider.GetRequiredService<RoleService>().CreateAsync(reader)).Succeeded);
        var store = setup.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 0, "bootstrap", default));
        using var browser = fixture.Browser();
        var credentials = await fixture.IssueAsync(browser, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope,
            callbackUri: callback, userName: "security-admin@example.test");
        using var workspace = fixture.Browser();
        workspace.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.GetProperty("access_token").GetString());
        workspace.DefaultRequestHeaders.Add("X-Panda-Identity-Workspace", Secret);
        var shell = new string('A', 64);
        const string path = "/admin-api/hosted-actions/roles/";
        async Task<JsonElement> Preview(params string[] names)
        {
            using var response = await workspace.PostAsJsonAsync(path + "preview",
                new HostedAdminActionRequest(MfaOperations.AdminUpdateRoles, target.Id, names, shell, new string('b', 43)));
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadFromJsonAsync<JsonElement>();
        }
        async Task<HttpStatusCode> Confirm(Guid id, string? session = null)
        {
            using var response = await workspace.PostAsJsonAsync(path + "confirm", new InlineConfirmation(id, session ?? shell));
            return response.StatusCode;
        }
        if (reason is not null)
        {
            await using var check = fixture.Context();
            if (reason == "totp-expired")
            {
                var session = await check.AccountBrowserSessions.SingleAsync();
                session.MfaVerifiedAt = clock.GetUtcNow().ToUnixTimeSeconds() - 570;
                await check.SaveChangesAsync();
            }
            var pending = (await Preview("reader")).GetProperty("operationId").GetGuid();
            switch (reason)
            {
                case "logout":
                    const string shellClient = "panda-account-admin-web";
                    var logout = new Uri("http://localhost/logout");
                    await fixture.RegisterClientAsync(shellClient, logoutUri: logout);
                    var tokens = await fixture.IssueAsync(browser, shellClient, "openid email offline_access", silent: true);
                    using (var logoutClient = fixture.Browser())
                    using (var form = new FormUrlEncodedContent(new Dictionary<string, string>
                    {
                        ["client_id"] = shellClient, ["post_logout_redirect_uri"] = logout.AbsoluteUri,
                        ["id_token_hint"] = tokens.GetProperty("id_token").GetString()!,
                    }))
                    using (var ack = await logoutClient.PostAsync("/connect/logout", form))
                    {
                        Assert.Equal(HttpStatusCode.Redirect, ack.StatusCode);
                        Assert.Equal("1", Assert.Single(ack.Headers.GetValues("X-Panda-Sso-Revoked")));
                    }
                    break;
                case "regrant":
                    Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, false, 1, "operator", default));
                    Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 2, "operator", default));
                    break;
                case "freeze":
                    var active = (await users.ReloadAsync(actor.Id))!;
                    active.Status = UserStatus.Frozen;
                    Assert.True((await users.UpdateAsync(active)).Succeeded);
                    break;
                case "security-version":
                    Assert.True((await users.UpdateSecurityStampAsync((await users.ReloadAsync(actor.Id))!)).Succeeded);
                    break;
                case "totp-expired":
                    clock.Advance();
                    break;
                case "preview-expired":
                    for (var minute = 0; minute < 6; minute++) clock.Advance();
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(reason));
            }
            var status = await Confirm(pending);
            if (reason == "preview-expired") Assert.Equal(HttpStatusCode.Conflict, status);
            else if (reason == "totp-expired") Assert.Equal(HttpStatusCode.Forbidden, status);
            else Assert.Contains(status, new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden });
            Assert.False(await check.UserRoles.AnyAsync(row => row.UserId == target.Id));
            Assert.False(await check.AdminAuditLogs.AnyAsync(row => row.TargetId == target.Id && row.Action == AdminAuditAction.UserUpdateRoles));
            Assert.False(await check.SecurityEvents.AnyAsync(row => row.UserId == target.Id && row.EventType == "user.roles_changed"));
            return;
        }
        Assert.Equal("hosted", (await Preview("reader", "admin")).GetProperty("mode").GetString());
        var first = (await Preview("reader")).GetProperty("operationId").GetGuid();
        Assert.Equal(HttpStatusCode.Conflict, await Confirm(first, new string('B', 64)));
        Assert.Equal(HttpStatusCode.Conflict, await Confirm(first));
        var stale = (await Preview("reader")).GetProperty("operationId").GetGuid();
        await using var db = fixture.Context();
        var entry = await db.AccountBrowserSessions.SingleAsync();
        var at = entry.MfaVerifiedAt;
        entry.MfaEventVersion++;
        await db.SaveChangesAsync();
        Assert.Equal(HttpStatusCode.Forbidden, await Confirm(stale));
        entry.MfaMethod = MfaClaimTypes.RecoveryCode;
        entry.MfaEventVersion++;
        await db.SaveChangesAsync();
        Assert.Equal("stepUp", (await Preview("reader")).GetProperty("mode").GetString());
        entry.MfaMethod = MfaClaimTypes.Totp;
        entry.MfaVerifiedAt = at - 601;
        entry.MfaEventVersion++;
        await db.SaveChangesAsync();
        Assert.Equal("stepUp", (await Preview("reader")).GetProperty("mode").GetString());
        entry.MfaVerifiedAt = at;
        entry.MfaEventVersion++;
        await db.SaveChangesAsync();
        var id = (await Preview("reader")).GetProperty("operationId").GetGuid();
        var results = await Task.WhenAll(Confirm(id), Confirm(id));
        Assert.Contains(HttpStatusCode.OK, results);
        Assert.Contains(HttpStatusCode.Conflict, results);
        var audit = await db.AdminAuditLogs.SingleAsync(row => row.TargetId == target.Id && row.Action == AdminAuditAction.UserUpdateRoles);
        Assert.Contains(id.ToString(), audit.Detail);
        var removal = (await Preview()).GetProperty("operationId").GetGuid();
        db.RoleClaims.Add(new PandaRoleClaim { RoleId = reader.Id, ClaimType = "fixture", ClaimValue = "changed", Scope = "test" });
        await db.SaveChangesAsync();
        Assert.Equal(HttpStatusCode.Conflict, await Confirm(removal));
        Assert.Equal("hosted", (await Preview()).GetProperty("mode").GetString());
        Assert.Equal(1, await db.UserRoles.CountAsync(row => row.UserId == target.Id));
    }

    [PostgresTheory]
    [InlineData("closed")]
    [InlineData("other")]
    [InlineData("add")]
    [InlineData("remove")]
    [InlineData("stale")]
    [InlineData("password")]
    [InlineData("event")]
    [InlineData("no-current-browser")]
    [InlineData("wrong-confirmation")]
    [InlineData("logout-pending")]
    [InlineData("logout-disabled")]
    [InlineData("identity-regranted")]
    [InlineData("invalid-totp")]
    public async Task DesignatedCloudRole(string scenario)
    {
        var clock = new ProtocolClock();
        var peer = new LoopbackPeer();
        var owner = Guid.NewGuid().ToString("N");
        var cloud = new PandaRole { Name = "cloud-admin" };
        var callback = new Uri(AccountIdentityCallbackRegistrationCommand.LoginCallback);
        await using var fixture = await SecurityProtocolFixture.CreateAsync(services =>
        {
            services.AddSingleton<IStartupFilter>(peer);
            services.AddSingleton<TimeProvider>(clock);

        }, new Dictionary<string, string>
        {
            ["IdentityWorkspace:CloudRoleOnly"] = (scenario != "closed").ToString(),
            ["IdentityWorkspace:CloudRoleId"] = cloud.Id,
            ["IdentityWorkspace:CloudRoleRevision"] = "fixture-1",
            ["Auth:CloudAdminSubject"] = scenario == "other" ? "another" : owner,
            ["IdentityWorkspace:ActionChannelSecret"] = Secret,
            [AccountAdmission.UnifiedConfigurationKey] = "true",
            ["Auth:EmailLogin:AccountAdminEnabled"] = "true",
            ["Auth:ApplicationGrants:AdminShell"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = "true",
            [$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = "true",
            [LoginSessionService.AccountSsoKey] = "true",
            [PandaAuthSessionApi.SharedLogoutEnabled] = "true",
        }, userId: owner);
        await fixture.EnableTotpAsync();
        await fixture.RegisterClientAsync(PandaAuthAdminApi.ClientId, PandaAuthAdminApi.Scope, PandaAuthAdminApi.Audience, callback);
        using var setup = fixture.Host.Services.CreateScope();
        var users = setup.ServiceProvider.GetRequiredService<UserService>();
        var actor = (await users.FindByIdAsync(fixture.UserId))!;
        Assert.True((await setup.ServiceProvider.GetRequiredService<RoleService>().CreateAsync(cloud)).Succeeded);
        if (scenario == "remove") Assert.True((await users.AddToRoleAsync(actor, "cloud-admin")).Succeeded);
        var store = setup.ServiceProvider.GetRequiredService<ApplicationGrantStore>();
        Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 0, "bootstrap", default));
        using var browser = fixture.Browser();
        var credentials = await fixture.IssueAsync(browser, PandaAuthAdminApi.ClientId, "openid roles " + PandaAuthAdminApi.Scope,
            callbackUri: callback, userName: "security-admin@example.test");
        using var workspace = fixture.Browser();
        workspace.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.GetProperty("access_token").GetString());
        workspace.DefaultRequestHeaders.Add("X-Panda-Identity-Workspace", Secret);
        var shell = new string('A', 64);
        const string path = "/admin-api/hosted-actions";
        var op = scenario == "remove" ? MfaOperations.CloudSelfRemove : MfaOperations.CloudSelfAdd;
        Assert.False(MfaOperations.IsValid(op));
        var request = new HostedAdminActionRequest(op, owner, null, shell, new string('b', 43));
        async Task<HttpStatusCode> Prepare(HostedAdminActionRequest input)
        {
            using var response = await workspace.PostAsJsonAsync(path, input);
            return response.StatusCode;
        }
        if (scenario == "closed" || scenario == "other")
        {
            Assert.Equal(scenario == "closed" ? HttpStatusCode.BadRequest : HttpStatusCode.Forbidden, await Prepare(request));
            return;
        }
        Assert.Equal(HttpStatusCode.BadRequest, await Prepare(request with { TargetId = "other" }));
        Assert.Equal(HttpStatusCode.BadRequest, await Prepare(request with { Roles = ["admin"] }));
        Assert.Equal(HttpStatusCode.BadRequest, await Prepare(request with { Operation = MfaOperations.AdminUpdateRoles, Roles = [] }));
        using var prepared = await workspace.PostAsJsonAsync(path, request);
        Assert.Equal(HttpStatusCode.OK, prepared.StatusCode);
        var preparedAction = await prepared.Content.ReadFromJsonAsync<JsonElement>();
        var ticket = preparedAction.GetProperty("ticket").GetString()!;
        Assert.NotEqual(Guid.Empty, preparedAction.GetProperty("actionId").GetGuid());
        browser.DefaultRequestHeaders.Add("X-Panda-Admin-Action", ticket);
        using var details = await browser.GetAsync("/account/security/admin-action/details");
        Assert.Equal(HttpStatusCode.OK, details.StatusCode);
        var view = await details.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(view.TryGetProperty("targetId", out _));
        Assert.Equal(preparedAction.GetProperty("actionId").GetGuid(), view.GetProperty("actionId").GetGuid());
        Assert.True(view.GetProperty("passwordRequired").GetBoolean());
        Assert.Equal(op, view.GetProperty("operation").GetString());
        browser.DefaultRequestHeaders.Add("RequestVerificationToken", view.GetProperty("csrf").GetString());
        clock.Advance();
        using var confirmed = await browser.PostAsJsonAsync("/account/security/admin-action/confirm",
            new HostedAdminConfirmation(scenario == "invalid-totp" ? "invalid" : fixture.CurrentTotpCode(clock.GetUtcNow()),
                scenario == "password" ? "" : fixture.AdminPassword));
        if (scenario is "password" or "invalid-totp")
        {
            Assert.True((int)confirmed.StatusCode is >= 400 and < 500);
            await using var rejected = fixture.Context();
            Assert.False(await rejected.SecurityEvents.AnyAsync(e => e.EventType == "admin.hosted_action_confirmed"));
            Assert.False(await rejected.UserRoles.AnyAsync(r => r.RoleId == cloud.Id));
            return;
        }
        Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
        var location = new Uri((await confirmed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("location").GetString()!);
        var fragment = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Fragment.TrimStart('#'));
        var redemption = new HostedAdminRedemption(ticket, Guid.ParseExact(fragment["confirmation"].ToString(), "N"), shell);
        // Only the isolated issuer fixture can read this browser's cookie. A workspace
        // request on its own must fail even with an otherwise valid confirmation.
        peer.Confirmation = scenario == "wrong-confirmation" ? Guid.NewGuid() : redemption.Confirmation;
        browser.DefaultRequestHeaders.Authorization = workspace.DefaultRequestHeaders.Authorization;
        browser.DefaultRequestHeaders.Add("X-Panda-Identity-Workspace", Secret);
        var submit = scenario == "no-current-browser" ? workspace : browser;
        async Task<HttpStatusCode> Redeem(HostedAdminRedemption input)
        {
            using var response = await submit.PostAsJsonAsync(path + "/redeem", input);
            return response.StatusCode;
        }
        Assert.Equal(HttpStatusCode.Forbidden, await Redeem(redemption with { ShellSession = new string('B', 64) }));
        if (scenario == "stale")
            setup.ServiceProvider.GetRequiredService<IConfiguration>()["IdentityWorkspace:CloudRoleRevision"] = "fixture-2";
        if (scenario == "logout-disabled")
            setup.ServiceProvider.GetRequiredService<IConfiguration>()[PandaAuthSessionApi.SharedLogoutEnabled] = "false";
        if (scenario == "identity-regranted")
        {
            Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, false, 1, "bootstrap", default));
            Assert.NotNull(await store.ChangeAsync(actor.Id, ApplicationGrant.IdentityAdmin, true, 2, "bootstrap", default));
        }
        if (scenario == "event")
        {
            await using var changed = fixture.Context();
            var session = await changed.AccountBrowserSessions.SingleAsync();
            session.MfaEventVersion++;
            await changed.SaveChangesAsync();
        }
        // Hold the same transaction lock as an in-flight logout on a separate connection.
        // A conflict after the tentative role and audit writes must roll both back.
        await using var concurrent = fixture.Context();
        await using var logout = scenario == "logout-pending" ? await concurrent.Database.BeginTransactionAsync() : null;
        if (logout is not null)
        {
            var hash = (await concurrent.AccountBrowserSessions.SingleAsync()).SessionIdHash;
            await concurrent.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock(hashtextextended({hash}, 0))");
        }
        var applied = scenario is "add" or "remove";
        var expected = scenario switch
        {
            "no-current-browser" or "wrong-confirmation" => HttpStatusCode.Forbidden,
            "identity-regranted" => HttpStatusCode.Unauthorized,
            _ => applied ? HttpStatusCode.OK : HttpStatusCode.Conflict,
        };
        Assert.Equal(expected, await Redeem(redemption));
        if (logout is not null) await logout.RollbackAsync();
        var retry = await Redeem(redemption);
        Assert.True(retry is HttpStatusCode.Conflict or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden);
        await using var check = fixture.Context();
        Assert.Equal(applied ? 1 : 0, await check.AdminAuditLogs.CountAsync(row =>
            row.ActorUserId == owner && row.TargetId == owner && row.Action == AdminAuditAction.UserUpdateRoles));
        Assert.Equal(applied ? 1 : 0, await check.SecurityEvents.CountAsync(row =>
            row.UserId == owner && row.EventType == "user.roles_changed"));
        var final = await (from ur in check.UserRoles join r in check.Roles on ur.RoleId equals r.Id
                           where ur.UserId == owner orderby r.Name select r.Name).ToArrayAsync();
        Assert.Equal(scenario == "add" ? new[] { "admin", "cloud-admin" } : new[] { "admin" }, final);
    }

    private sealed class LoopbackPeer : IStartupFilter
    {
        internal Guid Confirmation { get; set; }
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            // TestServer has no real TCP peer. The synthetic backend enters over loopback.
            app.Use(async (context, downstream) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Loopback;
                if (Confirmation != Guid.Empty && context.Request.Path == "/admin-api/hosted-actions/redeem")
                {
                    var (_, login) = await context.RequestServices.GetRequiredService<LoginSessionService>()
                        .ForAuthorizationAsync(context, LoginSessionService.PublicScheme, PandaAuthAdminApi.ClientId, workspace: true);
                    if (login.Succeeded) context.Features.Set(new CloudRoleBrowser(login.Principal!, Confirmation,
                        (_, instance, _) => Task.FromResult(instance == new string('A', 64))));
                }
                await downstream(context);
            });
            next(app);
        };
    }

    private sealed class ProtocolClock : TimeProvider
    {
        private int offsetSeconds;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddSeconds(Volatile.Read(ref offsetSeconds));
        public void Advance() => Interlocked.Add(ref offsetSeconds, 60);
    }
}
