using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public class AdminUsersControllerTests
{
    private static (AdminUsersController Controller, ServiceProvider Provider, StubTokenRevoker Revoker) Create(IConfiguration? configuration = null, string? databaseName = null)
    {
        var (provider, revoker) = AdminTestHost.Create(databaseName);
        var controller = new AdminUsersController(
            provider.GetRequiredService<UserService>(),
            provider.GetRequiredService<RoleService>(),
            provider.GetRequiredService<SessionSecurityService>(),
            provider.GetRequiredService<AdminAuditWriter>(),
            provider.GetRequiredService<SecurityEventWriter>(),
            TestGrants.Create(provider),
            provider.GetRequiredService<PandaAuthDbContext>(),
            provider.GetRequiredService<ILoggerFactory>().CreateLogger<AdminUsersController>(), configuration)
        {
            ControllerContext = new() { HttpContext = AdminTestHost.HttpContext(provider) },
        };
        return (controller, provider, revoker);
    }

    private static async Task<PandaUser> SeedUserAsync(ServiceProvider provider, string userName, string? email = null, UserStatus status = UserStatus.Active)
    {
        var manager = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = userName, Email = email, Status = status };
        await manager.CreateAsync(user, "Passw0rd!1234");
        return user;
    }

    [Fact]
    public async Task CreateEmailInvitation_WithholdsPasswordAndRequiresActivation()
    {
        var (controller, provider, _) = Create();
        using var ownedProvider = provider;
        var result = await controller.Create(new AdminCreateUserRequest
        {
            Email = " invited@example.test ", ActivateByEmail = true, DisplayName = "Invited user",
        }, default);
        var created = Assert.IsType<AdminCreateUserResponse>(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Null(created.Password);
        Assert.Equal("invited@example.test", created.Email);
        var account = await provider.GetRequiredService<UserService>().FindByIdAsync(created.Id);
        Assert.Equal(AccountAudience.Public, account!.Audience);
        Assert.True(account.EmailActivationPending);
        Assert.False(account.EmailConfirmed);
    }

    [Fact]
    public async Task ApplicationGrantWritesRequireSeparateAuthorityAndBoundMfa()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        var (controller, provider, _) = Create(config);
        using var ownedProvider = provider;
        var request = new AdminUsersController.ApplicationGrantRequest(ApplicationGrant.IdentityAdmin, true, 0);
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(
            await controller.SetApplicationGrant("target", request, default)).StatusCode);
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(
            await controller.GetApplicationGrants("target", default)).StatusCode);
        config["Auth:ApplicationGrants:Operators"] = "actor-1";
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(
            await controller.SetApplicationGrant("actor-1", request, default)).StatusCode);
        Assert.IsType<BadRequestResult>(
            await controller.SetApplicationGrant("target", request with { ExpectedVersion = -1 }, default));
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(
            await controller.SetApplicationGrant("target", request, default)).StatusCode);
        config[$"Auth:ApplicationGrants:Migration:{ApplicationGrant.IdentityAdmin}"] = "target";
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(
            await controller.SetApplicationGrant("target", request, default)).StatusCode);
        config["IdentityWorkspace:GrantMigrationOnly"] = "true";
        foreach (var denied in new[] { request with { Enabled = false }, request with { ExpectedVersion = 1 },
                     request with { ApplicationKey = ApplicationGrant.AccountAdmin } })
            Assert.Equal(403, Assert.IsType<StatusCodeResult>(
                await controller.SetApplicationGrant("target", denied, default)).StatusCode);
        var challenge = Assert.IsType<ObjectResult>(await controller.SetApplicationGrant("target", request, default));
        Assert.Equal(403, challenge.StatusCode);
        var payload = System.Text.Json.JsonSerializer.SerializeToElement(challenge.Value);
        Assert.Equal(MfaOperations.AdminSetApplicationGrant, payload.GetProperty("operation").GetString());
        Assert.True(payload.GetProperty("passwordRequired").GetBoolean());
        var parameters = payload.GetProperty("parameters");
        Assert.Equal(ApplicationGrant.IdentityAdmin, parameters.GetProperty("applicationKey").GetString());
        Assert.Equal("0", parameters.GetProperty("expectedVersion").GetString());
        Assert.Equal("true", parameters.GetProperty("enabled").GetString());
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().ApplicationGrants);
    }

    [Fact]
    public async Task UnifiedCreationRejectsInitialAdminRoleAndRequiresInvitationInEmailMode()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountWebEnabled"] = "true";
        var (controller, provider, _) = Create(config);
        using var owned = provider;
        foreach (var grant in new[] { true, false })
        {
            var request = new AdminCreateUserRequest("new-user", "new@example.test", null, null, grant);
            var result = Assert.IsType<ObjectResult>(await controller.Create(request, default));
            Assert.Equal(grant ? 400 : 409, result.StatusCode);
        }
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().Users);
    }

    private static AdminPageResult<AdminUserSummary> PageOf(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        return Assert.IsType<AdminPageResult<AdminUserSummary>>(ok.Value);
    }

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(1_073_741_825)]
    public async Task List_OverflowingOffset_ReturnsEmptyPage(int requestedPage)
    {
        var (controller, provider, _) = Create();
        await using var ownedProvider = provider;
        await SeedUserAsync(provider, "paging-user");

        var page = PageOf(await controller.List(null, null, requestedPage, 20, null, null, CancellationToken.None));

        Assert.Equal(1, page.Total);
        Assert.Equal(requestedPage, page.Page);
        Assert.Equal(20, page.PageSize);
        Assert.Empty(page.Items);
    }

    [Fact]
    public async Task List_FiltersByQueryStatusAndPages()
    {
        var (controller, provider, _) = Create();
        await SeedUserAsync(provider, "alice", "alice@example.com");
        await SeedUserAsync(provider, "bob", "bob@example.com");
        await SeedUserAsync(provider, "carol", "carol@example.com", UserStatus.Frozen);

        var byUser = PageOf(await controller.List("ALI", null, null, null, null, null, CancellationToken.None));
        Assert.Equal(1, byUser.Total);
        Assert.Equal("alice", byUser.Items.Single().UserName);

        var byStatus = PageOf(await controller.List(null, UserStatus.Frozen, null, null, null, null, CancellationToken.None));
        Assert.Equal("carol", byStatus.Items.Single().UserName);

        var paged = PageOf(await controller.List(null, null, 1, 2, null, null, CancellationToken.None));
        Assert.Equal(3, paged.Total);
        Assert.Equal(2, paged.Items.Count);
        Assert.Equal(2, paged.PageSize);

        // 上限保护：pageSize 超过 MaxPageSize 被钳制而不是放大查询。
        var capped = PageOf(await controller.List(null, null, 1, 9999, null, null, CancellationToken.None));
        Assert.Equal(AdminUsersController.MaxPageSize, capped.PageSize);
    }

    [Fact]
    public async Task Detail_ReturnsRolesAndLockoutFields()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "dave");
        var roleManager = provider.GetRequiredService<RoleService>();
        await roleManager.CreateAsync(new PandaRole { Name = PandaUser.AdminRole });
        await provider.GetRequiredService<UserService>().AddToRoleAsync(user, PandaUser.AdminRole);

        var ok = Assert.IsType<OkObjectResult>(await controller.Detail(user.Id));
        var detail = Assert.IsType<AdminUserDetail>(ok.Value);
        Assert.Equal("dave", detail.UserName);
        Assert.Contains(PandaAuthRoles.Admin, detail.Roles);
    }

    [Fact]
    public async Task PublicFreezeCycleRequiresSeparateProofAndDoesNotReviveLogin()
    {
        var (controller, provider, revoker) = Create(databaseName: Guid.NewGuid().ToString("N"));
        using var owned = provider;
        var users = provider.GetRequiredService<UserService>();
        var user = new PandaUser { Audience = AccountAudience.Public, UserName = "freeze-cycle",
            Email = "freeze-cycle@example.test", EmailConfirmed = true };
        Assert.True((await users.CreateAsync(user, "Passw0rd!1234")).Succeeded);

        async Task<string> Login()
        {
            using var scope = provider.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            var current = await scope.ServiceProvider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
            await scope.ServiceProvider.GetRequiredService<LoginSessionService>().SignInAsync(
                context, current!, false, AccountAudience.Public, emailLogin: true);
            return context.Response.Headers.SetCookie.Single()!.Split(';')[0];
        }
        async Task<bool> Accepted(string cookie)
        {
            using var scope = provider.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers.Cookie = cookie;
            return (await context.AuthenticateAsync(LoginSessionService.PublicScheme)).Succeeded;
        }

        var original = await Login();
        Assert.True(await Accepted(original));
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id,
            TestGrants.Status(UserStatus.Frozen));
        Assert.IsType<OkObjectResult>(await controller.SetStatus(user.Id, new(UserStatus.Frozen), default));
        Assert.False(await Accepted(original));
        Assert.IsNotType<OkObjectResult>(await controller.SetStatus(user.Id, new(UserStatus.Active), default));
        Assert.Equal(UserStatus.Frozen, (await users.FindByIdAsync(user.Id))!.Status);
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id,
            TestGrants.Status(UserStatus.Active));
        Assert.IsType<OkObjectResult>(await controller.SetStatus(user.Id, new(UserStatus.Active), default));
        Assert.False(await Accepted(original));
        Assert.True(await Accepted(await Login()));
        Assert.Equal([user.Id, user.Id], revoker.RevokedUsers);
    }

    [Fact]
    public async Task Freeze_SetsStatus_RevokesTokens_WritesAudit()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "eve");

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id, TestGrants.Status(UserStatus.Frozen));
        var ok = Assert.IsType<OkObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(UserStatus.Frozen), CancellationToken.None));
        Assert.Equal(UserStatus.Frozen, Assert.IsType<AdminUserSummary>(ok.Value).Status);

        // 用户侧
        Assert.Equal(UserStatus.Frozen,
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Status);
        // 令牌吊销恰好一次、目标是该用户
        Assert.Equal([user.Id], revoker.RevokedUsers);
        // 审计：动作、操作者、目标、IP（来自测试HttpContext的连接层）
        var entry = Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
        Assert.Equal(AdminAuditAction.UserFreeze, entry.Action);
        // 操作授权演员是真实种子管理员（TestGrants.AuthorizeAsync 装配的主体），不再是桩 sub。
        Assert.Equal(controller.HttpContext.User.FindFirst(Claims.Subject)!.Value, entry.ActorUserId);
        Assert.Equal(controller.HttpContext.User.FindFirst(Claims.Name)!.Value, entry.ActorUserName);
        Assert.Equal(user.Id, entry.TargetId);
        Assert.Equal("203.0.113.10", entry.IpAddress);
        Assert.Contains("Active", entry.Detail);
        Assert.Contains("Frozen", entry.Detail);
        var securityEvent = Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().SecurityEvents,
            item => item.EventType == "user.status_changed");
        Assert.Equal("user.status_changed", securityEvent.EventType);
        Assert.Equal(user.Id, securityEvent.UserId);
    }

    [Fact]
    public async Task Unfreeze_IsAuditedSeparately()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "frank", status: UserStatus.Frozen);

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id, TestGrants.Status(UserStatus.Active));
        Assert.IsType<OkObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(UserStatus.Active), CancellationToken.None));
        var entry = Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
        Assert.Equal(AdminAuditAction.UserUnfreeze, entry.Action);
    }

    [Fact]
    public async Task SetStatus_Idempotent_NoRevocationNoAudit()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "grace"); // Active
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id, TestGrants.Status(UserStatus.Active));

        var ok = Assert.IsType<OkObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(UserStatus.Active), CancellationToken.None));
        Assert.Equal(UserStatus.Active, Assert.IsType<AdminUserSummary>(ok.Value).Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Theory]
    [InlineData(UserStatus.Deleted)]
    public async Task SetStatus_RejectsNonToggleableStatus(UserStatus status)
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "heidi");

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id, TestGrants.Status(status));

        var problem = Assert.IsType<ObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(status), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
    }

    [Fact]
    public async Task SetStatus_RejectsTransitionsFromDeleted()
    {
        var (controller, provider, revoker) = Create();
        // 终态守卫：解冻/冻结请求不得「复活」已注销账号（绕过注销的逐字确认门禁）。
        var user = await SeedUserAsync(provider, "deleted-target", status: UserStatus.Deleted);
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id, TestGrants.Status(UserStatus.Active));

        var problem = Assert.IsType<ObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(UserStatus.Active), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        Assert.Equal(UserStatus.Deleted,
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task ResetPassword_GeneratesCompliantPassword_Revokes_Audits()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "ivan");
        user.EmailConfirmed = true;
        await provider.GetRequiredService<UserService>().UpdateAsync(user);
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        var pendingReset = new PasswordResetRequest
        {
            SubjectId = user.Id,
            NormalizedTarget = "IVAN@EXAMPLE.COM",
            TokenHash = "pending-reset-token-hash",
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(20),
        };
        db.PasswordResetRequests.Add(pendingReset);
        await db.SaveChangesAsync();
        // 快照值而不是引用：user 是被跟踪的实体，控制器操作会就地改它。
        var stampBefore = user.SecurityStamp;

        var ok = Assert.IsType<OkObjectResult>(
            await controller.ResetPassword(user.Id, null, CancellationToken.None));
        var password = Assert.IsType<AdminResetPasswordResponse>(ok.Value).Password;

        // 生成的密码真实可用（走 UserManager 校验与哈希验证）。
        var manager = provider.GetRequiredService<UserService>();
        var reloaded = await manager.FindByIdAsync(user.Id);
        Assert.True(await manager.CheckPasswordAsync(reloaded!, password));
        // 安全戳被刷新（Cookie 会话失效口径）。
        Assert.NotEqual(stampBefore, reloaded!.SecurityStamp);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.NotNull((await db.PasswordResetRequests.SingleAsync()).ConsumedAt);
        Assert.Equal(AdminAuditAction.UserResetPassword,
            Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable()).Action);
    }

    [Fact]
    public async Task ResetPassword_CompletesRevocationAndAuditAfterRequestCancellation()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "cancelled-reset");
        using var cancellation = new CancellationTokenSource();
        revoker.OnUserRevoked = () => cancellation.Cancel();

        var result = await controller.ResetPassword(user.Id, null, cancellation.Token);

        Assert.IsType<OkObjectResult>(result);
        Assert.False(revoker.LastUserRevocationTokenCanBeCanceled);
        Assert.Equal(user.Id, Assert.Single(revoker.RevokedUsers));
        Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
        Assert.Contains(provider.GetRequiredService<PandaAuthDbContext>().SecurityEvents.AsEnumerable(),
            entry => entry.EventType == "user.password_reset");
    }

    [Fact]
    public async Task ResetPassword_WithCustomPassword_SucceedsAndAuditsGeneratedFalse()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "judy");

        var ok = Assert.IsType<OkObjectResult>(
            await controller.ResetPassword(user.Id, new AdminResetPasswordRequest("Custom!Passw0rdX"), CancellationToken.None));
        Assert.Equal("Custom!Passw0rdX", Assert.IsType<AdminResetPasswordResponse>(ok.Value).Password);

        var manager = provider.GetRequiredService<UserService>();
        Assert.True(await manager.CheckPasswordAsync((await manager.FindByIdAsync(user.Id))!, "Custom!Passw0rdX"));
        Assert.Contains("generated\":false", Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable()).Detail);
    }

    [Fact]
    public async Task ResetPassword_WithoutMfa_IsForbiddenBeforeMutation()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "reset-without-mfa");
        controller.ControllerContext.HttpContext.User = AdminTestHost.AdminPrincipalWithoutMfa();

        var result = await controller.ResetPassword(user.Id, null, CancellationToken.None);

        AdminMfaResponseTests.AssertStepUpResponse(result);
        Assert.Empty(revoker.RevokedUsers);
    }

    [Fact]
    public async Task Create_WithoutMfa_IsForbiddenBeforeMutation()
    {
        var (controller, provider, _) = Create();
        controller.ControllerContext.HttpContext.User = AdminTestHost.AdminPrincipalWithoutMfa();

        var result = await controller.Create(
            new AdminCreateUserRequest("create-without-mfa", null, null, null, GrantAdminRole: false),
            CancellationToken.None);

        AdminMfaResponseTests.AssertStepUpResponse(result);
        Assert.Null(await provider.GetRequiredService<UserService>().FindByNameAsync("create-without-mfa"));
    }

    [Fact]
    public async Task SetStatus_ByTheAccountOwnerIsRejected()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "self-freeze");

        controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(Claims.Subject, user.Id),
            new Claim(Claims.Name, "self-freeze"),
            new Claim(Claims.Role, PandaAuthRoles.Admin),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Method, PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Totp),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.VerifiedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()),
        ], "TestBearer", Claims.Name, Claims.Role));
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminSetStatus, user.Id,
            TestGrants.Status(UserStatus.Frozen), actorId: user.Id, replacePrincipal: false, password: "Passw0rd!1234");

        var problem = Assert.IsType<ObjectResult>(
            await controller.SetStatus(user.Id, new AdminUserStatusRequest(UserStatus.Frozen), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        // 未发生状态变更、吊销与审计。
        Assert.Equal(UserStatus.Active,
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task ResetPassword_ByTheAccountOwnerIsRejected()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "self-reset");

        // 把操作者主体换成目标账号本人（sub 对齐），断言自重置被拒且无任何副作用。
        controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(Claims.Subject, user.Id),
            new Claim(Claims.Name, "self-reset"),
            new Claim(Claims.Role, PandaAuthRoles.Admin),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Method, PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Totp),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.VerifiedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()),
        ], "TestBearer", Claims.Name, Claims.Role));

        var problem = Assert.IsType<ObjectResult>(
            await controller.ResetPassword(user.Id, null, CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        // 未发生密码变更、吊销与审计。
        var manager = provider.GetRequiredService<UserService>();
        Assert.True(await manager.CheckPasswordAsync((await manager.FindByIdAsync(user.Id))!, "Passw0rd!1234"));
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task ResetPassword_WithInvalidCustomPassword_RejectsAndKeepsOldPasswordWorking()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "kate"); // 初始密码 Passw0rd!1234
        var stampBefore = user.SecurityStamp;

        var problem = Assert.IsType<ObjectResult>(
            await controller.ResetPassword(user.Id, new AdminResetPasswordRequest("short"), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        // 关键回归：失败路径必须回滚旧哈希——账号仍能用旧密码登录，而不是被锁死。
        var manager = provider.GetRequiredService<UserService>();
        var reloaded = await manager.FindByIdAsync(user.Id);
        Assert.True(await manager.CheckPasswordAsync(reloaded!, "Passw0rd!1234"));
        // 失败路径不得留下任何副作用：AddPasswordAsync 内部轮换过的安全戳必须一并还原，
        // 否则一次「没发生的」重置也会把目标既有 Cookie 会话全部踹下线。
        Assert.Equal(stampBefore, reloaded!.SecurityStamp);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    // ---- 建号（Create） ----

    private static AdminUserDetail DetailOf(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        return Assert.IsType<AdminUserDetail>(ok.Value);
    }

    private static AdminAuditLog SingleAudit(ServiceProvider provider)
        => Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());

    private static void ActAs(AdminUsersController controller, string userId, string userName)
        => controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(Claims.Subject, userId),
            new Claim(Claims.Name, userName),
            new Claim(Claims.Role, PandaAuthRoles.Admin),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Method, PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Totp),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.VerifiedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()),
        ], "TestBearer", Claims.Name, Claims.Role));

    private static async Task EnsureAdminRoleAsync(ServiceProvider provider)
    {
        var roleManager = provider.GetRequiredService<RoleService>();
        if (!await roleManager.RoleExistsAsync(PandaUser.AdminRole))
        {
            await roleManager.CreateAsync(new PandaRole { Name = PandaUser.AdminRole });
        }
    }

    [Fact]
    public async Task Create_GeneratesPassword_SetsAdminChannel_Audits()
    {
        var (controller, provider, _) = Create();
        var manager = provider.GetRequiredService<UserService>();

        var ok = Assert.IsType<OkObjectResult>(
            await controller.Create(new AdminCreateUserRequest("new-user", "new@example.com", "纽", null, GrantAdminRole: false), CancellationToken.None));
        var response = Assert.IsType<AdminCreateUserResponse>(ok.Value);

        // 生成的明文密码仅本次返回且真实可用。
        Assert.False(string.IsNullOrEmpty(response.Password));
        var reloaded = await manager.FindByIdAsync(response.Id);
        Assert.True(await manager.CheckPasswordAsync(reloaded!, response.Password!));
        Assert.Equal(RegisterChannel.Admin, reloaded!.RegisterChannel);
        Assert.False(reloaded.EmailConfirmed);
        Assert.Equal(AdminAuditAction.UserCreate, SingleAudit(provider).Action);
        Assert.Contains("generatedPassword\":true", SingleAudit(provider).Detail);
    }

    [Fact]
    public async Task Create_WithCustomPassword_DoesNotReturnPlaintext()
    {
        var (controller, provider, _) = Create();
        var manager = provider.GetRequiredService<UserService>();

        var ok = Assert.IsType<OkObjectResult>(
            await controller.Create(new AdminCreateUserRequest("custom-pw", null, null, "Custom!Passw0rdX", GrantAdminRole: false), CancellationToken.None));
        var response = Assert.IsType<AdminCreateUserResponse>(ok.Value);

        Assert.Null(response.Password);
        Assert.True(await manager.CheckPasswordAsync((await manager.FindByIdAsync(response.Id))!, "Custom!Passw0rdX"));
        Assert.Contains("generatedPassword\":false", SingleAudit(provider).Detail);
    }

    [Fact]
    public async Task Create_RejectsDuplicateUserName()
    {
        var (controller, provider, _) = Create();
        await SeedUserAsync(provider, "dup-user");

        var problem = Assert.IsType<ObjectResult>(
            await controller.Create(new AdminCreateUserRequest("dup-user", null, null, null, GrantAdminRole: false), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
    }

    [Fact]
    public async Task Create_RejectsWeakPassword()
    {
        var (controller, provider, _) = Create();

        var problem = Assert.IsType<ObjectResult>(
            await controller.Create(new AdminCreateUserRequest("weak-pw", null, null, "short", GrantAdminRole: false), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
        // 账号未残留：策略不过的建号不落库。
        Assert.Null(await provider.GetRequiredService<UserService>().FindByNameAsync("weak-pw"));
    }

    [Fact]
    public async Task Create_GrantAdminRole_AssignsAdminRole()
    {
        var (controller, provider, _) = Create();
        await EnsureAdminRoleAsync(provider);

        var ok = Assert.IsType<OkObjectResult>(
            await controller.Create(new AdminCreateUserRequest("born-admin", null, null, null, GrantAdminRole: true), CancellationToken.None));
        var response = Assert.IsType<AdminCreateUserResponse>(ok.Value);

        Assert.Contains(PandaAuthRoles.Admin,
            await provider.GetRequiredService<UserService>().GetRolesAsync(
                (await provider.GetRequiredService<UserService>().FindByIdAsync(response.Id))!));
    }

    [Fact]
    public async Task Create_GrantAdminRole_WithoutSeededRole_AccountStillCreatedAndAudited()
    {
        var (controller, provider, _) = Create();
        // 刻意不播种 admin 角色：部分成功必须留痕（账号建成即审计），并如实报 500 指引补救。
        var manager = provider.GetRequiredService<UserService>();

        var problem = Assert.IsType<ObjectResult>(
            await controller.Create(new AdminCreateUserRequest("orphan-admin", null, null, null, GrantAdminRole: true), CancellationToken.None));
        Assert.Equal(StatusCodes.Status500InternalServerError, problem.StatusCode);

        var created = await manager.FindByNameAsync("orphan-admin");
        Assert.NotNull(created);
        var entry = SingleAudit(provider);
        Assert.Equal(AdminAuditAction.UserCreate, entry.Action);
        Assert.Contains("roleGrantError", entry.Detail);
    }

    // ---- 角色管理（UpdateRoles） ----

    [Fact]
    public async Task UpdateRoles_GrantsAdmin_Revokes_Audits()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "role-grant");
        var stampBefore = user.SecurityStamp;

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles(PandaAuthRoles.Admin));
        var detail = DetailOf(await controller.UpdateRoles(user.Id, new AdminUserRolesRequest([PandaAuthRoles.Admin]), CancellationToken.None));

        Assert.Equal([PandaAuthRoles.Admin], detail.Roles);
        var rolesReloaded = await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
        Assert.NotEqual(stampBefore, rolesReloaded!.SecurityStamp);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        var entry = SingleAudit(provider);
        Assert.Equal(AdminAuditAction.UserUpdateRoles, entry.Action);
        Assert.Contains("admin", entry.Detail);
    }

    [Fact]
    public async Task UpdateRoles_RemovesAdmin()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "role-remove");
        await provider.GetRequiredService<UserService>().AddToRoleAsync(user, PandaUser.AdminRole);

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles());
        var detail = DetailOf(await controller.UpdateRoles(user.Id, new AdminUserRolesRequest([]), CancellationToken.None));

        Assert.Empty(detail.Roles);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.Equal(AdminAuditAction.UserUpdateRoles, SingleAudit(provider).Action);
    }

    [Fact]
    public async Task UpdateRoles_RejectsSelfDemotion()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "self-demote");
        await provider.GetRequiredService<UserService>().AddToRoleAsync(user, PandaUser.AdminRole);
        ActAs(controller, user.Id, "self-demote");
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id,
            TestGrants.Roles(), actorId: user.Id, replacePrincipal: false, password: "Passw0rd!1234");

        var problem = Assert.IsType<ObjectResult>(
            await controller.UpdateRoles(user.Id, new AdminUserRolesRequest([]), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        // 角色未动、无吊销无审计。
        Assert.Contains(PandaAuthRoles.Admin,
            await provider.GetRequiredService<UserService>().GetRolesAsync(user));
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task UpdateRoles_RejectsUnknownRole()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "unknown-role");

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles("nope"));

        var problem = Assert.IsType<ObjectResult>(
            await controller.UpdateRoles(user.Id, new AdminUserRolesRequest(["nope"]), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task UpdateRoles_Idempotent_NoRevocationNoAudit()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "role-same");
        await provider.GetRequiredService<UserService>().AddToRoleAsync(user, PandaUser.AdminRole);

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles(PandaAuthRoles.Admin));
        var detail = DetailOf(await controller.UpdateRoles(user.Id, new AdminUserRolesRequest([PandaAuthRoles.Admin]), CancellationToken.None));

        Assert.Equal([PandaAuthRoles.Admin], detail.Roles);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task UpdateRoles_CaseVariant_IsIdempotent()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "role-case");
        await provider.GetRequiredService<UserService>().AddToRoleAsync(user, PandaUser.AdminRole);

        // 角色名比较与 Identity 的规范化一致（大小写不敏感）：变体不得把幂等请求折进增删路径。
        // 授权绑定请求原文（ADMIN 变体），与控制器的规范化口径一致。
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles("ADMIN"));
        var detail = DetailOf(await controller.UpdateRoles(user.Id, new AdminUserRolesRequest(["ADMIN"]), CancellationToken.None));

        Assert.Equal([PandaAuthRoles.Admin], detail.Roles);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task UpdateRoles_OnDeletedAccount_IsRejected()
    {
        var (controller, provider, revoker) = Create();
        await EnsureAdminRoleAsync(provider);
        var user = await SeedUserAsync(provider, "deleted-roles", status: UserStatus.Deleted);

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminUpdateRoles, user.Id, TestGrants.Roles(PandaAuthRoles.Admin));

        var problem = Assert.IsType<ObjectResult>(
            await controller.UpdateRoles(user.Id, new AdminUserRolesRequest([PandaAuthRoles.Admin]), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    // ---- 解锁（Unlock） ----

    // ---- 解锁（Unlock） ----

    [Fact]
    public async Task Unlock_ClearsLockoutAndFailedCount_Audits()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "locked-out");
        var manager = provider.GetRequiredService<UserService>();
        await manager.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddMinutes(5));
        user.AccessFailedCount = 3;
        await manager.UpdateAsync(user);

        var detail = DetailOf(await controller.Unlock(user.Id, CancellationToken.None));

        Assert.Null(detail.LockoutEnd);
        Assert.Equal(0, detail.AccessFailedCount);
        // 解锁不吊销令牌：锁定只挡新登录，不使既有令牌失效。
        Assert.Empty(revoker.RevokedUsers);
        Assert.Equal(AdminAuditAction.UserUnlock, SingleAudit(provider).Action);
    }

    [Fact]
    public async Task Unlock_IdempotentWhenNotLocked()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "not-locked");

        DetailOf(await controller.Unlock(user.Id, CancellationToken.None));

        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    // ---- 独立踢下线（RevokeTokens） ----

    [Fact]
    public async Task RevokeTokens_RevokesAndAudits_WithoutTouchingStatus()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "kick-me");

        var ok = Assert.IsType<OkObjectResult>(
            await controller.RevokeTokens(user.Id, CancellationToken.None));

        // 仅吊销令牌：账号状态、凭据、锁定态一律不动（与冻结的差别就是这些副作用）。
        var detail = Assert.IsType<AdminUserDetail>(ok.Value);
        Assert.Equal(UserStatus.Active, detail.Status);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        var entry = Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
        Assert.Equal(AdminAuditAction.UserRevokeTokens, entry.Action);
        Assert.Equal("actor-1", entry.ActorUserId);
        Assert.Equal(user.Id, entry.TargetId);
        Assert.Equal("203.0.113.10", entry.IpAddress);
    }

    [Fact]
    public async Task RevokeTokens_ByTheAccountOwnerIsRejected()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "self-kick");

        controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(Claims.Subject, user.Id),
            new Claim(Claims.Name, "self-kick"),
            new Claim(Claims.Role, PandaAuthRoles.Admin),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Method, PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.Totp),
            new Claim(PandaAuth.Server.Infrastructure.Security.Mfa.MfaClaimTypes.VerifiedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()),
        ], "TestBearer", Claims.Name, Claims.Role));

        var problem = Assert.IsType<ObjectResult>(
            await controller.RevokeTokens(user.Id, CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        // 未发生吊销与审计：自助登出是自查会话的正道。
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task RevokeTokens_DeletedUserIsRejected()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "deleted-kick", status: UserStatus.Deleted);

        var problem = Assert.IsType<ObjectResult>(
            await controller.RevokeTokens(user.Id, CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task RevokeTokens_UnknownUserReturns404()
    {
        var (controller, _, revoker) = Create();

        Assert.IsType<NotFoundResult>(await controller.RevokeTokens("missing-user", CancellationToken.None));
        Assert.Empty(revoker.RevokedUsers);
    }

    // ---- 在线会话只读视图（Sessions）与列表排序 ----

    [Fact]
    public async Task LegacyAdminDirectoryDoesNotExposeWorkspaceSecuritySummary()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "directory-member");
        ActAs(controller, "legacy", "admin");
        var result = await controller.ListV2(null, null, null, null, null, null, default);
        var page = Assert.IsType<AdminPageResult<AdminUserSummaryV2>>(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Null(Assert.Single(page.Items, item => item.Id == user.Id).Security);
    }

    [Fact]
    public async Task Sessions_ReturnsOnlyValidRefreshTokens_WithoutSensitiveFields()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "session-user");
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new OpenIddictEntityFrameworkCoreToken
        {
            Id = "rt-1",
            Subject = user.Id,
            Status = Statuses.Valid,
            Type = TokenTypeHints.RefreshToken,
            Payload = "{\"secret\":\"must-not-leak\"}",
            ReferenceId = "reference-handle",
            CreationDate = DateTime.UtcNow.AddDays(-1),
            ExpirationDate = DateTime.UtcNow.AddDays(13),
        });
        // 噪声：已吊销的 refresh 与有效的 access 都不得出现在视图里（AT 10 分钟即亡，非会话）。
        db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new OpenIddictEntityFrameworkCoreToken
        {
            Id = "rt-revoked", Subject = user.Id, Status = Statuses.Revoked, Type = TokenTypeHints.RefreshToken,
        });
        db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new OpenIddictEntityFrameworkCoreToken
        {
            Id = "at-1", Subject = user.Id, Status = Statuses.Valid, Type = TokenTypeHints.AccessToken,
        });
        await db.SaveChangesAsync();

        var ok = Assert.IsType<OkObjectResult>(await controller.Sessions(user.Id, CancellationToken.None));
        var sessions = Assert.IsType<List<AdminUserSession>>(ok.Value);
        var entry = Assert.Single(sessions);
        Assert.Equal("rt-1", entry.Id);
        Assert.Equal("refresh_token", entry.Type);
        Assert.Equal(typeof(AdminUserSession), entry.GetType());
    }

    [Fact]
    public async Task Sessions_UnknownUserReturns404()
    {
        var (controller, _, _) = Create();

        Assert.IsType<NotFoundResult>(await controller.Sessions("missing-user", CancellationToken.None));
    }

    [Fact]
    public async Task List_SortsByWhitelistedKeys_AndFallsBackForUnknown()
    {
        var (controller, provider, _) = Create();
        await SeedUserAsync(provider, "carol");
        await SeedUserAsync(provider, "alice");
        await SeedUserAsync(provider, "bob");

        var ascending = PageOf(await controller.List(null, null, null, null, "userName", "asc", CancellationToken.None));
        Assert.Equal(new[] { "alice", "bob", "carol" }, ascending.Items.Select(item => item.UserName).ToArray());

        // 参数大小写不敏感。
        var descending = PageOf(await controller.List(null, null, null, null, "USERNAME", "DESC", CancellationToken.None));
        Assert.Equal(new[] { "carol", "bob", "alice" }, descending.Items.Select(item => item.UserName).ToArray());

        // 缺省与白名单外取值：createdAt 倒序回退（种子顺序即时间升序）。
        var fallback = PageOf(await controller.List(null, null, null, null, "hacker;--", null, CancellationToken.None));
        Assert.Equal(new[] { "bob", "alice", "carol" }, fallback.Items.Select(item => item.UserName).ToArray());
    }

    // ---- 资料编辑（UpdateProfile） ----

    [Fact]
    public async Task UpdateProfile_WithoutIfMatch_RequiresPrecondition()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "missing-precondition");
        var result = await controller.UpdateProfile(user.Id, new AdminUserProfileRequest { DisplayName = "Changed" }, CancellationToken.None);
        Assert.Equal(428, Assert.IsType<ObjectResult>(result).StatusCode);
        Assert.Empty(revoker.RevokedUsers);
    }

    private static async Task<IActionResult> PatchWithLatestAsync(
        AdminUsersController controller, string id, AdminUserProfileRequest request, CancellationToken cancellationToken)
    {
        await controller.Detail(id);
        controller.Request.Headers.IfMatch = controller.Response.Headers.ETag.ToString();
        return await controller.UpdateProfile(id, request, cancellationToken);
    }

    [Fact]
    public async Task UpdateProfile_RejectsAnOlderProfileRevisionAndPreservesOmittedEmail()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "concurrent-name", "login@example.test");
        user.EmailConfirmed = true;
        await provider.GetRequiredService<UserService>().UpdateAsync(user);
        await controller.Detail(user.Id);
        var staleTag = controller.Response.Headers.ETag.ToString();
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.UserProfiles.Add(new UserProfile { UserId = user.Id, DisplayName = "Me name", Revision = new string('a', 32) });
        await db.SaveChangesAsync();

        controller.Request.Headers.IfMatch = staleTag;
        var stale = await controller.UpdateProfile(user.Id, new AdminUserProfileRequest { DisplayName = "Stale" }, CancellationToken.None);
        Assert.Equal(412, Assert.IsType<ObjectResult>(stale).StatusCode);
        Assert.Empty(revoker.RevokedUsers);

        var updated = DetailOf(await PatchWithLatestAsync(controller, user.Id,
            new AdminUserProfileRequest { DisplayName = "Current" }, CancellationToken.None));
        Assert.Equal("login@example.test", updated.Email);
        Assert.True(updated.EmailConfirmed);
        Assert.Equal("Current", updated.DisplayName);
    }

    [Theory]
    [InlineData("{\"region\":null}")]
    [InlineData("{\"region\":\"cn-sh\"}")]
    public void RetiredRegionIsRejectedDuringJsonBinding(string json)
    {
        var options = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        Assert.Throws<System.Text.Json.JsonException>(() => System.Text.Json.JsonSerializer.Deserialize<AdminUserProfileRequest>(json, options));
        Assert.Throws<System.Text.Json.JsonException>(() => System.Text.Json.JsonSerializer.Deserialize<AdminCreateUserRequest>(json, options));
    }

    [Fact]
    public async Task UpdateProfile_UpdatesDisplayName_Audits()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "profile-edit");

        var detail = DetailOf(await PatchWithLatestAsync(controller,
            user.Id, new AdminUserProfileRequest { DisplayName = "新昵称" }, CancellationToken.None));

        Assert.Equal("新昵称", detail.Nickname);
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        Assert.Equal("新昵称", (await db.UserProfiles.FindAsync(user.Id))?.DisplayName);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        var entry = SingleAudit(provider);
        Assert.Equal(AdminAuditAction.UserUpdateProfile, entry.Action);
        Assert.Contains("nicknameChanged\":true", entry.Detail);
        Assert.Contains("emailChanged\":false", entry.Detail);
    }

    [Fact]
    public async Task UpdateProfile_UsesDisplayNameAndDistinguishesOmissionFromNull()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "profile-name");
        var options = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        AdminUserProfileRequest Parse(string json)
            => System.Text.Json.JsonSerializer.Deserialize<AdminUserProfileRequest>(json, options)!;

        var result = await PatchWithLatestAsync(controller, user.Id, Parse("""{"displayName":"Administrator","nickname":"PandaAdmin"}"""), CancellationToken.None);
        Assert.Equal(400, Assert.IsType<ObjectResult>(result).StatusCode);
        Assert.Empty(revoker.RevokedUsers);

        var name = Parse("""{"displayName":" Administrator "}""");
        Assert.Equal("Administrator", DetailOf(await PatchWithLatestAsync(controller, user.Id, name, CancellationToken.None)).DisplayName);
        Assert.Equal("Administrator", DetailOf(await PatchWithLatestAsync(controller, user.Id, Parse("{}"), CancellationToken.None)).DisplayName);

        var clear = Parse("""{"displayName":null}""");
        Assert.Contains("\"displayName\":null", System.Text.Json.JsonSerializer.Serialize(clear, options));
        Assert.Null(DetailOf(await PatchWithLatestAsync(controller, user.Id, clear, CancellationToken.None)).DisplayName);
        Assert.Equal([user.Id, user.Id], revoker.RevokedUsers);
    }

    [Fact]
    public async Task UpdateProfile_CannotReplaceLoginEmailAfterEmailModeIsEnabled()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:EmailLogin:PlatformEnabled"] = "true",
        }).Build();
        var (controller, provider, revoker) = Create(configuration);
        using var ownedProvider = provider;
        var user = await SeedUserAsync(provider, "email-login", "current@example.test");

        var result = await PatchWithLatestAsync(controller, user.Id,
            new AdminUserProfileRequest { Email = "replacement@example.test" }, CancellationToken.None);
        var problem = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status409Conflict, problem.StatusCode);
        Assert.Equal("current@example.test",
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Email);
        Assert.Empty(revoker.RevokedUsers);
    }

    [Fact]
    public async Task UpdateProfile_EmailChangeResetsConfirmation()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "email-change", "old@example.com");
        var manager = provider.GetRequiredService<UserService>();
        await manager.FindByIdAsync(user.Id);
        user.EmailConfirmed = true;
        await manager.UpdateAsync(user);

        var detail = DetailOf(await PatchWithLatestAsync(controller,
            user.Id, new AdminUserProfileRequest(Email: "new@example.com", Nickname: null), CancellationToken.None));

        Assert.Equal("new@example.com", detail.Email);
        Assert.False(detail.EmailConfirmed);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.Contains("emailChanged\":true", SingleAudit(provider).Detail);
    }

    [Fact]
    public async Task UpdateProfile_ClearingEmailResetsConfirmation()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "email-clear", "gone@example.com");
        // 预置已验证：清空邮箱必须连带重置验证标记，否则断言空洞。
        var manager = provider.GetRequiredService<UserService>();
        user.EmailConfirmed = true;
        await manager.UpdateAsync(user);

        var detail = DetailOf(await PatchWithLatestAsync(controller,
            user.Id, new AdminUserProfileRequest(Email: null, Nickname: null), CancellationToken.None));

        Assert.Null(detail.Email);
        Assert.False(detail.EmailConfirmed);
        Assert.Equal([user.Id], revoker.RevokedUsers);
    }

    [Fact]
    public async Task UpdateProfile_OnDeletedAccount_IsRejected()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "deleted-profile", status: UserStatus.Deleted);

        var problem = Assert.IsType<ObjectResult>(
            await PatchWithLatestAsync(controller,
                user.Id, new AdminUserProfileRequest(Email: "x@example.com", Nickname: null), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task UpdateProfile_Idempotent_NoRevocationNoAudit()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "profile-same", "same@example.com");

        DetailOf(await PatchWithLatestAsync(controller,
            user.Id, new AdminUserProfileRequest(Email: "same@example.com", Nickname: null), CancellationToken.None));

        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    // ---- 重置两步验证（ResetTwoFactor） ----

    [Fact]
    public async Task ResetTwoFactor_EnabledAccountClearsBlockAndRevokesSessions()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "two-fa");
        user.TwoFactorEnabled = true;
        await provider.GetRequiredService<UserService>().UpdateAsync(user);
        var stampBefore = user.SecurityStamp;

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminResetTwoFactor, user.Id, null);
        var detail = DetailOf(await controller.ResetTwoFactor(user.Id, CancellationToken.None));

        Assert.False(detail.TwoFactorEnabled);
        // 只读查找已改 AsNoTracking：控制器的修改落库而不回写测试本地实例，断言改为重取。
        var resetReloaded = await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
        Assert.False(resetReloaded!.TwoFactorEnabled);
        Assert.NotEqual(stampBefore, resetReloaded.SecurityStamp);
        Assert.Equal([user.Id], revoker.RevokedUsers);
    }

    [Fact]
    public async Task ResetTwoFactor_ClearsAllRecoveryCodes()
    {
        var (controller, provider, _) = Create();
        var user = await SeedUserAsync(provider, "reset-codes");
        var db = provider.GetRequiredService<PandaAuthDbContext>();
        db.MfaRecoveryCodes.AddRange(
            new MfaRecoveryCode { UserId = user.Id, CodeHash = "aa", Salt = "11" },
            new MfaRecoveryCode { UserId = user.Id, CodeHash = "bb", Salt = "22" });
        var other = await SeedUserAsync(provider, "reset-codes-other");
        db.MfaRecoveryCodes.Add(new MfaRecoveryCode { UserId = other.Id, CodeHash = "cc", Salt = "33" });
        await db.SaveChangesAsync();

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminResetTwoFactor, user.Id, null);
        DetailOf(await controller.ResetTwoFactor(user.Id, CancellationToken.None));

        Assert.Empty(await db.MfaRecoveryCodes.Where(code => code.UserId == user.Id).ToListAsync());
        Assert.Single(await db.MfaRecoveryCodes.Where(code => code.UserId == other.Id).ToListAsync());
        Assert.Contains(db.MfaRecoveryEvents, evt =>
            evt.TargetUserId == user.Id && evt.Reason == MfaRecoveryEvent.AdminResetReason);
    }

    [Fact]
    public async Task ResetTwoFactor_WhenLegacyFlagDisabled_StillRevokesSessionsAndWritesRecoveryAudit()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "no-two-fa");

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminResetTwoFactor, user.Id, null);
        DetailOf(await controller.ResetTwoFactor(user.Id, CancellationToken.None));

        Assert.Equal([user.Id], revoker.RevokedUsers);
        Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().MfaRecoveryEvents.AsEnumerable());
        Assert.Single(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    // ---- 注销（Deactivate，终态） ----

    [Fact]
    public async Task Deactivate_WithMatchingConfirmName_DeactivatesRevokesAudits()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "deactivate-me");
        var stampBefore = user.SecurityStamp;

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminDeactivate, user.Id, TestGrants.ConfirmUserName("deactivate-me"));
        var detail = DetailOf(await controller.Deactivate(
            user.Id, new AdminDeactivateRequest("deactivate-me"), CancellationToken.None));

        Assert.Equal(UserStatus.Deleted, detail.Status);
        var deactivateReloaded = await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
        Assert.NotEqual(stampBefore, deactivateReloaded!.SecurityStamp);
        Assert.Equal([user.Id], revoker.RevokedUsers);
        var entry = SingleAudit(provider);
        Assert.Equal(AdminAuditAction.UserDeactivate, entry.Action);
        Assert.Contains("Active", entry.Detail);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task Deactivate_BindsManualAccountIdToTheGrantAndTheTarget(bool matching, bool v2)
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "account-id-deactivate");
        var confirmation = matching ? user.Id : Guid.NewGuid().ToString();
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminDeactivate, user.Id,
            new Dictionary<string, string?> { ["confirmUserId"] = confirmation });

        var result = v2
            ? await controller.DeactivateV2(user.Id, new AdminDeactivateV2Request(confirmation), default)
            : await controller.Deactivate(user.Id, new AdminDeactivateRequest { ConfirmUserId = confirmation }, default);

        if (matching)
        {
            if (v2)
            {
                Assert.IsType<NoContentResult>(result);
                Assert.DoesNotContain("userName", SingleAudit(provider).Detail);
                var updated = await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
                Assert.Equal(UserStatus.Deleted, updated!.Status);
            }
            else
            {
                Assert.Equal(UserStatus.Deleted, DetailOf(result).Status);
            }
            Assert.Equal([user.Id], revoker.RevokedUsers);
        }
        else
        {
            Assert.Equal(StatusCodes.Status400BadRequest, Assert.IsType<ObjectResult>(result).StatusCode);
            Assert.Empty(revoker.RevokedUsers);
        }
    }

    [Fact]
    public async Task Deactivate_RejectsWrongConfirmName()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "confirm-name");

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminDeactivate, user.Id, TestGrants.ConfirmUserName("wrong-name"));

        var problem = Assert.IsType<ObjectResult>(
            await controller.Deactivate(user.Id, new AdminDeactivateRequest("wrong-name"), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        Assert.Equal(UserStatus.Active,
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task Deactivate_RejectsSelf()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "self-deactivate");
        ActAs(controller, user.Id, "self-deactivate");
        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminDeactivate, user.Id,
            TestGrants.ConfirmUserName("self-deactivate"), actorId: user.Id, replacePrincipal: false, password: "Passw0rd!1234");

        var problem = Assert.IsType<ObjectResult>(
            await controller.Deactivate(user.Id, new AdminDeactivateRequest("self-deactivate"), CancellationToken.None));
        Assert.Equal(StatusCodes.Status400BadRequest, problem.StatusCode);

        Assert.Equal(UserStatus.Active,
            (await provider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!.Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }

    [Fact]
    public async Task Deactivate_IdempotentForAlreadyDeleted()
    {
        var (controller, provider, revoker) = Create();
        var user = await SeedUserAsync(provider, "already-deleted", status: UserStatus.Deleted);

        await TestGrants.AuthorizeAsync(provider, controller, MfaOperations.AdminDeactivate, user.Id, TestGrants.ConfirmUserName("already-deleted"));
        var detail = DetailOf(await controller.Deactivate(
            user.Id, new AdminDeactivateRequest("already-deleted"), CancellationToken.None));

        Assert.Equal(UserStatus.Deleted, detail.Status);
        Assert.Empty(revoker.RevokedUsers);
        Assert.Empty(provider.GetRequiredService<PandaAuthDbContext>().AdminAuditLogs.AsEnumerable());
    }
}
