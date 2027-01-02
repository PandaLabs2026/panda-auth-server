using Microsoft.AspNetCore.Http;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Server.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

/// <summary>
/// 签发给 Access Token 的声明集合属对外契约：角色只在客户端申请了 roles scope 时才写入 AT。
///
/// 与 <see cref="AuthorizationUserinfoTests"/> 的分工：那个文件测 **userinfo 的输出侧**是否有
/// scope 守卫（合成一个已含角色的 AT 主体）；本文件测 **AT 的签发侧**是否根本不写入角色 ——
/// 两者独立，缺任一侧都会让未申请 roles 的客户端读到角色（经 AT 载荷或经内省）。
/// </summary>
public class AuthorizationTokenClaimsTests
{
    [Fact]
    public async Task Principal_WithoutRolesScope_OmitsRoleClaims()
    {
        using var provider = TestUserStoreHost.Create();
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "admin", "user");

        var principal = await controller.CreatePrincipalAsync(user, [Scopes.OpenId, Scopes.Profile],
            await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user));

        Assert.DoesNotContain(principal.Claims, claim => claim.Type == Claims.Role);
    }

    [Fact]
    public async Task Principal_WithRolesScope_IncludesRoleClaims()
    {
        using var provider = TestUserStoreHost.Create();
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "admin", "user");

        var principal = await controller.CreatePrincipalAsync(user, [Scopes.OpenId, Scopes.Roles],
            await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user));

        Assert.Equal(
            ["admin", "user"],
            principal.Claims
                .Where(claim => claim.Type == Claims.Role)
                .Select(claim => claim.Value)
                .OrderBy(value => value));
    }

    [Fact]
    public async Task Principal_AlwaysCarriesSubjectAndScopes()
    {
        using var provider = TestUserStoreHost.Create();
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "admin");

        var principal = await controller.CreatePrincipalAsync(user, [Scopes.OpenId],
            await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user));

        Assert.Equal(user.Id, principal.GetClaim(Claims.Subject));
        Assert.Equal([Scopes.OpenId], principal.GetScopes().ToArray());
    }

    [Fact]
    public async Task Principal_WithFleetScope_CarriesScopeResourceAsAudience()
    {
        // 资源服务器(Fleet Server)经内省校验受众:人类令牌若不含 scope 绑定的 Resources
        // (fleet.* → fleet-api),内省结果无 aud,OpenIddict 校验即 ID2093 一律 401。
        using var provider = TestUserStoreHost.Create();
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "admin");

        var scopeManager = provider.GetRequiredService<IOpenIddictScopeManager>();
        await scopeManager.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = "fleet.read",
            Resources = { "fleet-api" },
        });

        var principal = await controller.CreatePrincipalAsync(user, [Scopes.OpenId, "fleet.read"],
            await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user));

        Assert.Contains("fleet-api", principal.GetResources());
    }

    [Theory]
    [InlineData("localhost", false, true)]
    [InlineData("t0042-auth.pandacloud.cc", true, false)]
    [InlineData("t0042-auth.pandacloud.cc", true, true)]
    public async Task PandyTenantReceiptRequiresBothHostAndResource(string host, bool tenant, bool email)
    {
        // In-memory only. Never resolve or contact the example tenant hostname.
        using var provider = TestUserStoreHost.Create();
        var options = new TenantRoutingOptions
        {
            Enabled = true,
            Bindings = [new() { TenantId = "t0042", Product = TenantProduct.PandaAuth,
                Zone = "", RouteRevision = 7, State = TenantRouteState.Ready }]
        };
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString(host);
        var accessor = (TenantContextAccessor)provider.GetRequiredService<ITenantContextAccessor>();
        var scopes = provider.GetRequiredService<IOpenIddictScopeManager>();
        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = Scopes.Email, Resources = { FirstPartyClients.PandyServer }
        });
        var user = await SeedUserWithRolesAsync(provider, "user");
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        ClaimsPrincipal? result = null;
        var middleware = new TenantHostMiddleware(async _ =>
        {
            result = await controller.CreatePrincipalAsync(user,
                email ? [Scopes.OpenId, Scopes.Email] : [Scopes.OpenId],
                await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user),
                client: FirstPartyClients.PandyMobile);
        });
        await middleware.InvokeAsync(http, new TenantHostResolver(options), accessor, options);
        Assert.NotNull(result);
        Assert.Equal(tenant ? "t0042" : null, result.GetClaim(PandaAuthClaims.TenantId));
        Assert.Equal(tenant ? host : null, result.GetClaim(PandaAuthClaims.TenantHost));
        Assert.Equal(email, result.GetResources().Contains(FirstPartyClients.PandyServer));
        Assert.False(result.HasScope(Scopes.OfflineAccess));
    }

    [Fact]
    public async Task Principal_Carries_verified_tenant_claims_only_from_request_context()
    {
        using var provider = TestUserStoreHost.Create();
        var accessor = (TenantContextAccessor)provider.GetRequiredService<ITenantContextAccessor>();
        accessor.Current = new TenantContext(TenantId.Parse("t0042"), TenantProduct.PandaAuth, "s001",
            "t0042-auth.s001.pandacloud.cc", 3, TenantRouteState.Ready);
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "user");

        var principal = await controller.CreatePrincipalAsync(user, [Scopes.OpenId],
            await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user));

        Assert.Equal("t0042", principal.GetClaim(PandaAuthClaims.TenantId));
        Assert.Equal("t0042-auth.s001.pandacloud.cc", principal.GetClaim(PandaAuthClaims.TenantHost));
        foreach (var type in new[] { PandaAuthClaims.TenantId, PandaAuthClaims.TenantHost })
        {
            Assert.Contains(Destinations.IdentityToken, principal.FindFirst(type)!.GetDestinations());
            Assert.Contains(Destinations.AccessToken, principal.FindFirst(type)!.GetDestinations());
        }
    }

    [Fact]
    public async Task Principal_OnlyIncludesCustomClaimsWhenTheirScopeIsRequested()
    {
        using var provider = TestUserStoreHost.Create();
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = await SeedUserWithRolesAsync(provider, "user");
        var claims = provider.GetRequiredService<ClaimsPolicyService>();
        Assert.True((await claims.AddUserClaimAsync(user.Id, "panda:tenant", "tenant-a", "api")).Succeeded);

        var source = await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user);
        var withoutScope = await controller.CreatePrincipalAsync(user, [Scopes.OpenId], source);
        var withScope = await controller.CreatePrincipalAsync(user, [Scopes.OpenId, "api"], source);

        Assert.DoesNotContain(withoutScope.Claims, claim => claim.Type == "panda:tenant");
        Assert.Contains(withScope.Claims, claim => claim.Type == "panda:tenant" && claim.Value == "tenant-a");
    }

    [Fact]
    public async Task ClaimsPolicy_RejectsReservedAndUnnamespacedClaims()
    {
        using var provider = TestUserStoreHost.Create();
        var user = await SeedUserWithRolesAsync(provider, "user");
        var claims = provider.GetRequiredService<ClaimsPolicyService>();

        Assert.False((await claims.AddUserClaimAsync(user.Id, "role", "admin", "roles")).Succeeded);
        Assert.False((await claims.AddUserClaimAsync(user.Id, "tenant", "tenant-a", "api")).Succeeded);
    }

    [Fact]
    public async Task ClaimsPolicy_CanListAndRemoveUserAndRoleClaims()
    {
        using var provider = TestUserStoreHost.Create();
        var user = await SeedUserWithRolesAsync(provider, "user");
        var role = (await provider.GetRequiredService<RoleService>().FindByNameAsync("user"))!;
        var claims = provider.GetRequiredService<ClaimsPolicyService>();

        Assert.True((await claims.AddUserClaimAsync(user.Id, "panda:tenant", "tenant-a", "api")).Succeeded);
        Assert.True((await claims.AddRoleClaimAsync(role.Id, "panda:department", "engineering", "api")).Succeeded);

        var userClaim = Assert.Single(await claims.GetUserClaimsAsync(user.Id));
        var roleClaim = Assert.Single(await claims.GetRoleClaimsAsync(role.Id));
        Assert.Equal("panda:tenant", userClaim.ClaimType);
        Assert.Equal("panda:department", roleClaim.ClaimType);

        Assert.True((await claims.RemoveUserClaimAsync(user.Id, userClaim.Id)).Succeeded);
        Assert.True((await claims.RemoveRoleClaimAsync(role.Id, roleClaim.Id)).Succeeded);
        Assert.Empty(await claims.GetUserClaimsAsync(user.Id));
        Assert.Empty(await claims.GetRoleClaimsAsync(role.Id));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(MfaClaimTypes.Totp)]
    public async Task EmailEvidenceIsPrivateAndSurvivesExchange(string? method)
    {
        const string client = "panda-account-admin-web";
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:EmailLogin:AccountAdminEnabled"] = "true",
        }).Build();
        using var provider = TestUserStoreHost.Create(configuration: config);
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var user = new PandaUser { UserName = "user", Email = "user@example.test",
            EmailConfirmed = true, Audience = AccountAudience.Platform };
        Assert.True((await provider.GetRequiredService<UserService>().CreateAsync(user)).Succeeded);
        var legacy = await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user, method);
        Assert.False(AccountEmailLogin.Satisfied(config, client, legacy, user));
        var login = await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user, method, emailLogin: true);
        var code = await controller.CreatePrincipalAsync(user, [Scopes.OpenId], login);
        var refresh = await controller.CreatePrincipalAsync(user, [Scopes.OpenId], code, Claims.AuthenticationTime);
        foreach (var ticket in new[] { login, code, refresh })
        {
            Assert.True(AccountEmailLogin.Satisfied(config, client, ticket, user));
            Assert.Empty(Assert.Single(ticket.FindAll(AccountEmailLogin.Evidence)).GetDestinations());
        }
        user.EmailConfirmed = false;
        Assert.False(AccountEmailLogin.Satisfied(config, client, refresh, user));
    }

    private static async Task<PandaUser> SeedUserWithRolesAsync(IServiceProvider provider, params string[] roles)
    {
        var roleManager = provider.GetRequiredService<RoleService>();
        foreach (var role in roles)
        {
            if (await roleManager.FindByNameAsync(role) is null)
            {
                await roleManager.CreateAsync(new PandaRole { Name = role });
            }
        }

        var userManager = provider.GetRequiredService<UserService>();
        var user = new PandaUser
        {
            Audience = AccountAudience.Platform,
            UserName = "alice@example.com",
            Email = "alice@example.com",
            Status = UserStatus.Active,
        };
        await userManager.CreateAsync(user);
        await userManager.AddToRolesAsync(user, roles);

        return user;
    }
}
