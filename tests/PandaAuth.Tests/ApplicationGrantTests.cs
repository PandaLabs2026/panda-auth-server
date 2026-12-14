using Microsoft.AspNetCore.Authorization;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Configuration;
using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using OpenIddict.Abstractions;
using PandaAuth.Shared;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed class ApplicationGrantTests
{
    [Fact]
    public async Task IdentityWorkspaceRequiresExactCallbackLiveGrantRoleAndConfirmedTotp()
    {
        const string client = PandaAuthAdminApi.ClientId;
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        config["Auth:ApplicationGrants:AdminShell"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}"] = "true";
        var request = new OpenIddictRequest { ClientId = client,
            RedirectUri = AccountIdentityCallbackRegistrationCommand.LoginCallback };
        Assert.True(ApplicationGrantValidation.IdentityCallback(config, request));
        request.RedirectUri += "/other";
        Assert.False(ApplicationGrantValidation.IdentityCallback(config, request));
        using var host = TestUserStoreHost.Create(configuration: config);
        var users = host.GetRequiredService<UserService>();
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { EmailConfirmed = true, Email = "actor@example.test", UserName = "actor",
            Audience = AccountAudience.Public };
        Assert.True((await users.CreateAsync(user)).Succeeded);
        var store = host.GetRequiredService<ApplicationGrantStore>();
        var gate = host.GetRequiredService<ApplicationGrantValidation>();
        var token = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("sub", user.Id), new Claim("role", PandaAuthRoles.Admin),
            new Claim(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(user)),
            new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human)
        ], "test")).SetPresenters(client).SetAudiences(PandaAuthAdminApi.Audience).SetScopes(PandaAuthAdminApi.Scope);
        Assert.False(await gate.ValidateAsync(user.Id, client, null, token, default, workspace: true));
        await store.ChangeAsync(user.Id, ApplicationGrant.IdentityAdmin, true, 0, "operator", default);
        Assert.True(await gate.ValidateAsync(user.Id, client, null, token, default, workspace: true));
        var handler = new AdminResourceHandler(users, host.GetRequiredService<AccountAdmission>(), db);
        async Task<bool> Allowed()
        {
            var check = new AuthorizationHandlerContext([new AdminResourceRequirement()], token, null);
            await handler.HandleAsync(check);
            return check.HasSucceeded;
        }
        Assert.False(await Allowed());
        await host.GetRequiredService<RoleService>().CreateAsync(new PandaRole { Name = PandaAuthRoles.Admin });
        await users.AddToRoleAsync(user, PandaAuthRoles.Admin);
        // Role changes rotate the security stamp. Simulate a freshly authenticated principal.
        token.SetClaim(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(user));
        Assert.False(await Allowed());
        db.TotpFactors.Add(new MfaTotpFactor { UserId = user.Id, ConfirmedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        Assert.True(await Allowed());
        await store.ChangeAsync(user.Id, ApplicationGrant.IdentityAdmin, false, 1, "operator", default);
        Assert.False(await Allowed());
    }

    [Theory]
    [InlineData(ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin)]
    [InlineData(ApplicationGrant.IdentityAdmin, ApplicationGrant.AccountAdmin)]
    public async Task ShellRetainsOnlyOriginallyIssuedAndStillCurrentApplications(string first, string second)
    {
        const string client = "panda-account-admin-web";
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        config["Auth:ApplicationGrants:AdminShell"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{first}"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{second}"] = "true";
        using var host = TestUserStoreHost.Create(configuration: config);
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { EmailConfirmed = true, Email = "user@example.test", NormalizedEmail = "USER@EXAMPLE.TEST" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var gate = host.GetRequiredService<ApplicationGrantValidation>();
        var store = host.GetRequiredService<ApplicationGrantStore>();
        ClaimsPrincipal Ticket() => new ClaimsPrincipal(new ClaimsIdentity()).SetPresenters(client);
        var single = Ticket();
        Assert.False(await gate.ValidateAsync(user.Id, client, null, single, default));
        await store.ChangeAsync(user.Id, first, true, 0, "operator", default);
        Assert.True(await gate.ValidateAsync(user.Id, client, null, single, default));
        await store.ChangeAsync(user.Id, second, true, 0, "operator", default);
        var original = await gate.ShellAsync(user.Id, single, default);
        Assert.Equal(first == ApplicationGrant.AccountAdmin, original.Business > 0);
        Assert.Equal(first == ApplicationGrant.IdentityAdmin, original.Identity > 0);
        var both = Ticket();
        Assert.True(await gate.ValidateAsync(user.Id, client, null, both, default));
        Assert.Equal(new ApplicationGrantValidation.ShellAccess(1, 1), await gate.ShellAsync(user.Id, both, default));
        await store.ChangeAsync(user.Id, first, false, 1, "operator", default);
        await store.ChangeAsync(user.Id, first, true, 2, "operator", default);
        Assert.False(await gate.ValidateTokenAsync(user.Id, single, default));
        var refreshed = Ticket();
        Assert.True(await gate.ValidateAsync(user.Id, client, both, refreshed, default));
        var remaining = await gate.ShellAsync(user.Id, refreshed, default);
        Assert.Equal(second == ApplicationGrant.AccountAdmin, remaining.Business > 0);
        Assert.Equal(second == ApplicationGrant.IdentityAdmin, remaining.Identity > 0);
        Assert.False(await gate.ValidateAsync(user.Id, PandaAuthAdminApi.ClientId, refreshed, null, default));
        config["Auth:ApplicationGrants:AdminShell"] = "false";
        Assert.False(await gate.ValidateTokenAsync(user.Id, refreshed, default));
    }

    [Fact]
    public async Task AccountAdminUsesVerifiedIdentityAndLiveGrantWithoutPlatformMembership()
    {
        const string client = "panda-account-admin-web";
        const string key = ApplicationGrant.AccountAdmin;
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        config[$"Auth:ApplicationGrants:Enforce:{key}"] = "true";
        using var host = TestUserStoreHost.Create(configuration: config);
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Public, EmailConfirmed = true,
            Email = "test@example.test", NormalizedEmail = "TEST@EXAMPLE.TEST", PlatformAccessVersion = 4 };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var admission = host.GetRequiredService<AccountAdmission>();
        var gate = host.GetRequiredService<ApplicationGrantValidation>();
        var store = host.GetRequiredService<ApplicationGrantStore>();
        var token = new ClaimsPrincipal(new ClaimsIdentity()).SetPresenters(client);
        Assert.False(await gate.ValidateAsync(user.Id, client, null, token, default));
        await store.ChangeAsync(user.Id, key, true, 0, "operator", default);
        Assert.True(await gate.ValidateAsync(user.Id, client, null, token, default));
        Assert.True(await admission.AllowsTokenAsync(user, token, default));
        Assert.False(admission.Allows(user, AccountAudience.Platform));
        Assert.False(await gate.ValidateAsync(user.Id, PandaAuthAdminApi.ClientId, token, null, default));
        config["Auth:EmailLogin:AccountAdminEnabled"] = "false";
        Assert.False(await admission.AllowsTokenAsync(user, token, default));
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        await store.ChangeAsync(user.Id, key, false, 1, "operator", default);
        Assert.False(await admission.AllowsTokenAsync(user, token, default));
    }

    [Fact]
    public async Task RevocationAndRegrantInvalidateOldVersionWithoutChangingOtherApplication()
    {
        using var host = TestUserStoreHost.Create();
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "user@example.test", NormalizedEmail = "USER@EXAMPLE.TEST", EmailConfirmed = true, Audience = AccountAudience.Public };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var grants = new ApplicationGrantStore(db, TimeProvider.System);
        const string key = ApplicationGrant.AccountAdmin;
        const string other = ApplicationGrant.IdentityAdmin;
        Task<ApplicationGrantState?> Change(bool enabled, long version) =>
            grants.ChangeAsync(user.Id, key, enabled, version, "operator", default);

        Assert.Equal(new ApplicationGrantState(false, 0), await grants.ReadAsync(user.Id, key, default));
        Assert.Equal(new ApplicationGrantState(true, 1), await Change(true, 0));
        Assert.Equal(new ApplicationGrantState(true, 1), await Change(true, 0));
        Assert.Null(await Change(false, 0));
        Assert.Equal(new ApplicationGrantState(true, 1),
            await grants.ChangeAsync(user.Id, other, true, 0, "operator", default));
        Assert.Equal(new ApplicationGrantState(false, 2), await Change(false, 1));
        Assert.Equal(new ApplicationGrantState(false, 2), await Change(false, 1));
        Assert.Null(await Change(true, 0));
        var grant = await db.ApplicationGrants.SingleAsync(g => g.ApplicationKey == key);
        Assert.False(grant.Accepts(1));
        Assert.False(grant.Accepts(2));
        Assert.Equal("operator", grant.RevokedBy);
        Assert.Equal(new ApplicationGrantState(true, 3), await Change(true, 2));
        Assert.False(grant.Accepts(1));
        Assert.True(grant.Accepts(3));
        Assert.Null(grant.RevokedBy);
        Assert.Equal(new ApplicationGrantState(true, 1), await grants.ReadAsync(user.Id, other, default));
        Assert.Equal(4, await db.SecurityEvents.CountAsync());
        Assert.Equal(AccountAudience.Public, user.Audience);
    }

    [Theory]
    [InlineData("panda-account-admin-web", ApplicationGrant.AccountAdmin)]
    [InlineData(PandaAuthAdminApi.ClientId, ApplicationGrant.IdentityAdmin)]
    public async Task TicketsCannotOutliveRevocationOrMoveBetweenClients(string client, string key)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        using var host = TestUserStoreHost.Create(configuration: config);
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { EmailConfirmed = true, Email = "user@example.test", NormalizedEmail = "USER@EXAMPLE.TEST" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var store = host.GetRequiredService<ApplicationGrantStore>();
        var gate = host.GetRequiredService<ApplicationGrantValidation>();
        var legacy = new ClaimsPrincipal(new ClaimsIdentity()).SetPresenters(client);
        Assert.True(await gate.ValidateTokenAsync(user.Id, legacy, default));
        var setting = $"Auth:ApplicationGrants:Enforce:{key}";
        config[setting] = "true";
        Assert.False(await gate.ValidateTokenAsync(user.Id, legacy, default));
        var code = new ClaimsPrincipal(new ClaimsIdentity()).SetPresenters(client);
        Assert.False(await gate.ValidateAsync(user.Id, client, null, code, default));
        await store.ChangeAsync(user.Id, key, true, 0, "operator", default);
        Assert.True(await gate.ValidateAsync(user.Id, client, null, code, default));
        var refresh = new ClaimsPrincipal(new ClaimsIdentity()).SetPresenters(client);
        Assert.True(await gate.ValidateAsync(user.Id, client, code, refresh, default));
        Assert.True(await gate.ValidateTokenAsync(user.Id, refresh, default));
        Assert.False(await gate.ValidateAsync(user.Id, "bamboo-web", refresh, null, default));
        await store.ChangeAsync(user.Id, key, false, 1, "operator", default);
        Assert.False(await gate.ValidateTokenAsync(user.Id, refresh, default));
        config[setting] = "false";
        await store.ChangeAsync(user.Id, key, true, 2, "operator", default);
        Assert.False(await gate.ValidateTokenAsync(user.Id, refresh, default));
        Assert.False(await gate.ValidateAsync(user.Id, client, code, null, default));
    }

    [Fact]
    public async Task UnknownApplicationSelfGrantAndPendingAccountsCannotReceiveAccess()
    {
        using var host = TestUserStoreHost.Create();
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { EmailActivationPending = true };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var grants = new ApplicationGrantStore(db, TimeProvider.System);
        const string key = ApplicationGrant.IdentityAdmin;
        await Assert.ThrowsAsync<ArgumentException>(() => grants.ChangeAsync(user.Id, key, true, 0, user.Id, default));
        await Assert.ThrowsAsync<ArgumentException>(() => grants.ChangeAsync(user.Id, "unknown", true, 0, "operator", default));
        Assert.Null(await grants.ChangeAsync(user.Id, key, true, 0, "operator", default));
        Assert.Empty(db.ApplicationGrants);
        Assert.Empty(db.SecurityEvents);
    }
}
