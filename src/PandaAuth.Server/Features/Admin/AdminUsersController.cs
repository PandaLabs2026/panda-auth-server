using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Net.Http.Headers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Admin;

/// <summary>
/// 用户管理数据 API（admin BFF 专用，Bearer + admin 角色；路径不经公网）。
/// 冻结/重置/角色变更/注销都联动批量吊销：令牌即时失效是既定的安全边界要求。
/// </summary>
[Route("~/admin-api/users")]
[RequireConfirmedEmail]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme, Policy = AdminApiAuthorization.PolicyName)]
public sealed partial class AdminUsersController(
    UserService userManager,
    RoleService roleManager,
    SessionSecurityService sessionSecurity,
    AdminAuditWriter audit,
    SecurityEventWriter securityEvents,
    PandaAuth.Server.Infrastructure.Security.Mfa.MfaOperationGrantService grants,
    PandaAuthDbContext db,
    ILogger<AdminUsersController> logger,
    IConfiguration? configuration = null) : Controller
{
    internal const int MaxPageSize = 50;
    internal const int DefaultPageSize = 20;

    /// <summary>
    /// 用户列表：按用户名/邮箱模糊搜索、状态过滤、分页。
    /// 排序参数从宽（元仓 ADR 2026-10-11-admin-user-sessions-and-sorting）：
    /// orderBy 白名单 userName/email/createdAt（大小写不敏感），order 取 asc/desc；
    /// 缺省与非法值一律回退 createdAt+desc，不因探测性输入报错。
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] string? query,
        [FromQuery] UserStatus? status,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromQuery] string? orderBy,
        [FromQuery] string? order,
        CancellationToken cancellationToken)
    {
        var pageNumber = Math.Max(page ?? 1, 1);
        var size = Math.Clamp(pageSize ?? DefaultPageSize, 1, MaxPageSize);

        var users = userManager.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(query))
        {
            // 与 Identity 的默认规范化器（UpperInvariant）一致，大小写不敏感搜索。
            var normalized = query.Trim().ToUpperInvariant();
            users = users.Where(user =>
                user.NormalizedUserName!.Contains(normalized)
                || (user.NormalizedEmail != null && user.NormalizedEmail.Contains(normalized)));
        }

        if (status is { } statusFilter)
        {
            users = users.Where(user => user.Status == statusFilter);
        }

        var ascending = string.Equals(order?.Trim(), "asc", StringComparison.OrdinalIgnoreCase);
        IOrderedQueryable<PandaUser> ordered = (orderBy?.Trim().ToLowerInvariant()) switch
        {
            "username" => ascending ? users.OrderBy(user => user.NormalizedUserName!) : users.OrderByDescending(user => user.NormalizedUserName!),
            "email" => ascending ? users.OrderBy(user => user.NormalizedEmail!) : users.OrderByDescending(user => user.NormalizedEmail!),
            // 缺省与白名单外取值：createdAt 倒序（契约正本的从宽回退口径）。
            _ => ascending ? users.OrderBy(user => user.CreatedAt) : users.OrderByDescending(user => user.CreatedAt),
        };

        var total = await users.CountAsync(cancellationToken);
        var items = await ordered
            .Skip(PaginationOffset.Calculate(pageNumber, size))
            .Take(size)
            .Select(user => new
            {
                User = user,
                DisplayName = db.UserProfiles.Where(profile => profile.UserId == user.Id)
                    .Select(profile => profile.DisplayName).FirstOrDefault(),
            })
            .Select(row => new AdminUserSummary(row.User.Id, row.User.UserName!, row.User.Email,
                row.DisplayName, row.User.Status, row.User.CreatedAt) { DisplayName = row.DisplayName })
            .ToListAsync(cancellationToken);

        return Ok(new AdminPageResult<AdminUserSummary>(items, total, pageNumber, size));
    }

    [HttpGet("~" + PandaAuthAdminApi.UsersV2)]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public async Task<IActionResult> ListV2(
        [FromQuery(Name = "query")] string? accountQuery,
        [FromQuery] UserStatus? status,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromQuery] string? orderBy,
        [FromQuery] string? order,
        CancellationToken cancellationToken)
    {
        var pageNumber = Math.Max(page ?? 1, 1);
        var size = Math.Clamp(pageSize ?? DefaultPageSize, 1, MaxPageSize);
        var accounts = userManager.Users.AsNoTracking().Select(user => new
        {
            User = user,
            DisplayName = db.UserProfiles.Where(profile => profile.UserId == user.Id)
                .Select(profile => profile.DisplayName).FirstOrDefault(),
        });
        if (!string.IsNullOrWhiteSpace(accountQuery))
        {
            var input = accountQuery.Trim();
            var normalized = userManager.NormalizeEmail(input)!;
            accounts = accounts.Where(row => row.User.Id == input
                || (row.User.NormalizedEmail != null && row.User.NormalizedEmail.Contains(normalized))
                || (row.DisplayName != null && row.DisplayName.ToUpper().Contains(normalized)));
        }
        if (status is { } statusFilter)
            accounts = accounts.Where(row => row.User.Status == statusFilter);

        var ascending = string.Equals(order?.Trim(), "asc", StringComparison.OrdinalIgnoreCase);
        var ordered = orderBy?.Trim().ToLowerInvariant() switch
        {
            "displayname" => ascending ? accounts.OrderBy(row => row.DisplayName) : accounts.OrderByDescending(row => row.DisplayName),
            "email" => ascending ? accounts.OrderBy(row => row.User.NormalizedEmail) : accounts.OrderByDescending(row => row.User.NormalizedEmail),
            _ => ascending ? accounts.OrderBy(row => row.User.CreatedAt) : accounts.OrderByDescending(row => row.User.CreatedAt),
        };
        var total = await accounts.CountAsync(cancellationToken);
        var items = await ordered.ThenBy(row => row.User.Id)
            .Skip(PaginationOffset.Calculate(pageNumber, size)).Take(size)
            .Select(row => new AdminUserSummaryV2(
                row.User.Id, row.User.Email, row.DisplayName, row.User.Status, row.User.CreatedAt)
                { EmailConfirmed = row.User.EmailConfirmed })
            .ToListAsync(cancellationToken);
        if (items.Count > 0)
        {
            var ids = items.Select(item => item.Id).ToArray();
            var actor = User.FindFirstValue(Claims.Subject) ?? "";
            var editable = MayManageGrants(actor);
            var assignments = await db.ApplicationGrants.AsNoTracking()
                .Where(g => ids.Contains(g.UserId) && g.Version > 0)
                .Select(g => new { g.UserId, g.ApplicationKey, g.Enabled, g.Version }).ToListAsync(cancellationToken);
            var memberships = await (from membership in db.UserRoles
                join role in db.Roles on membership.RoleId equals role.Id
                where ids.Contains(membership.UserId) && role.Name != null
                select new { membership.UserId, role.Name }).ToListAsync(cancellationToken);
            // Only the independently authorized identity workspace receives this projection.
            // Bound both queries to the page. Never return session identifiers or event metadata.
            Dictionary<string, AdminUserSecuritySummary>? security = null;
            if (ApplicationGrantValidation.IdentityTicket(User))
            {
                var services = HttpContext.RequestServices;
                var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
                var enabled = services.GetRequiredService<LoginSessionService>().AccountSsoEnabled;
                var versions = await db.Users.AsNoTracking().Where(u => ids.Contains(u.Id) &&
                        u.Status == UserStatus.Active && u.SecurityStamp != null && u.SecurityStamp != "")
                    .Select(u => new PandaUser { Id = u.Id, SecurityStamp = u.SecurityStamp })
                    .ToListAsync(cancellationToken);
                var current = versions.Select(AccountSecurityVersion.From).ToArray();
                security = await db.Users.AsNoTracking().Where(u => ids.Contains(u.Id))
                    .Select(u => new
                    {
                        u.Id,
                        Bound = db.TotpFactors.Any(f => f.UserId == u.Id && f.ConfirmedAt != null && f.RevokedAt == null),
                        Sessions = enabled ? db.AccountBrowserSessions.Count(s =>
                            s.UserId == u.Id && s.ExpiresAt > now && current.Contains(s.SecurityVersion) &&
                            (s.PlatformVersion == null || (u.Audience == AccountAudience.Platform &&
                                s.PlatformVersion == u.PlatformAccessVersion)) &&
                            !db.SessionRevocations.Any(r => r.ClientId == PandaAuthSessionApi.SsoPartition &&
                                r.SessionIdHash == s.SessionIdHash && r.ExpiresAt > now)) : (int?)null,
                        Latest = db.SecurityEvents.Where(e => e.UserId == u.Id)
                            .OrderByDescending(e => e.CreatedAt).ThenByDescending(e => e.Id)
                            .Select(e => new { e.EventType, e.CreatedAt }).FirstOrDefault()
                    })
                    .ToDictionaryAsync(u => u.Id, u => new AdminUserSecuritySummary(
                        u.Bound, u.Sessions, u.Latest?.EventType, u.Latest?.CreatedAt), cancellationToken);
            }
            var applications = assignments.ToLookup(g => g.UserId);
            var roles = memberships.ToLookup(m => m.UserId, m => m.Name!);
            items = items.Select(item => item with
            {
                Security = security?.GetValueOrDefault(item.Id),
                Applications = applications[item.Id].Where(g => g.Enabled).Select(g => g.ApplicationKey)
                    .Order(StringComparer.Ordinal).ToArray(),
                EditableGrantVersions = editable && actor != item.Id
                    ? new[] { ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin, ApplicationGrant.CloudConsole, ApplicationGrant.PandaMadeAdmin }
                        .Where(key => CanChangeGrant(configuration, User, item.Id, key, true,
                            applications[item.Id].SingleOrDefault(g => g.ApplicationKey == key)?.Version ?? 0))
                        .ToDictionary(
                        key => key, key => applications[item.Id].SingleOrDefault(g => g.ApplicationKey == key)?.Version ?? 0)
                    : null,
                IdentityRoles = roles[item.Id].Order(StringComparer.Ordinal).ToArray(),
            }).ToList();
        }
        return Ok(new AdminPageResult<AdminUserSummaryV2>(items, total, pageNumber, size));
    }

    [HttpPost("~/admin-api/hosted-actions/users")]
    [RequestSizeLimit(2048)]
    public async Task<IActionResult> CreatePendingUser([FromBody] AdminCreateUserV2Request? input, CancellationToken ct)
    {
        var tickets = HttpContext.RequestServices.GetRequiredService<HostedAdminActionTickets>();
        if (configuration is null || !configuration.GetValue<bool>("IdentityWorkspace:EmailActivationUsers") ||
            configuration.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly") ||
            configuration.GetValue<bool>("IdentityWorkspace:GrantActionsOnly") ||
            configuration.GetValue<bool>("IdentityWorkspace:InlineRoles") ||
            configuration.GetValue<bool>("IdentityWorkspace:SingleAdminMigration") ||
            !tickets.WorkspaceEnabled || !tickets.AdmitWorkspace(HttpContext)) return NotFound();
        if (input?.Email is not { Length: > 0 and <= 254 } || input.DisplayName != null) return BadRequest();
        if (!ApplicationGrantValidation.IdentityTicket(User) || User.FindFirstValue("sub") is not { } actor ||
            User.FindAll(PandaAuthClaims.SsoSessionId).ToArray() is not [var session] ||
            !Guid.TryParseExact(session.Value, "N", out _)) return StatusCode(403);
        if (await userManager.FindByIdAsync(actor) is not { Audience: AccountAudience.Public })
            return StatusCode(403);

        var services = HttpContext.RequestServices;
        var sessions = await services.GetRequiredService<SessionRevocationService>()
            .LiveSessionsAsync(actor, session.Value, ct);
        if (sessions is null) return Unauthorized();
        var sessionHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, session.Value);
        var current = sessions.Single(s => s.SessionIdHash == sessionHash);
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow().ToUnixTimeSeconds();
        if (current is not { MfaMethod: MfaClaimTypes.Totp, MfaVerifiedAt: > 0, MfaEventVersion: > 0 }
            || current.MfaVerifiedAt > now) return StatusCode(428);

        return await CreateEmailActivationUserAsync(input, ct);
    }

    [HttpPost("~" + PandaAuthAdminApi.UsersV2)]
    public Task<IActionResult> CreateV2([FromBody] AdminCreateUserV2Request? request, CancellationToken ct)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return Task.FromResult<IActionResult>(AdminApiAuthorization.MfaRequired());
        return CreateEmailActivationUserAsync(request, ct);
    }

    private async Task<IActionResult> CreateEmailActivationUserAsync(AdminCreateUserV2Request? request, CancellationToken ct)
    {
        var result = await CreateUserAsync(request is null ? null : new AdminCreateUserRequest
        {
            Email = request.Email,
            DisplayName = request.DisplayName,
            ActivateByEmail = true,
        }, ct);
        return result is OkObjectResult { Value: AdminCreateUserResponse created }
            ? Ok(new AdminCreateUserV2Response(created.Id, created.Email!))
            : result;
    }

    /// <summary>
    /// 建号：密码缺省时服务端生成合规随机密码（明文仅本次响应返回一次）。
    /// 需要八小时内任一 MFA；建的是别人的号，不存在把自己锁在门外的路径。
    /// </summary>
    [HttpPost]
    public Task<IActionResult> Create(
        [FromBody] AdminCreateUserRequest? request,
        CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return Task.FromResult<IActionResult>(AdminApiAuthorization.MfaRequired());
        return CreateUserAsync(request, cancellationToken);
    }

    private async Task<IActionResult> CreateUserAsync(AdminCreateUserRequest? request, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid) return ValidationProblem(ModelState);

        if (request is null)
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "请求体不能为空");

        var unified = AccountAdmission.IsUnified(configuration);
        if (unified && request.GrantAdminRole)
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "请在账号激活后单独授予管理权限。");
        var activateByEmail = request.ActivateByEmail;
        var email = string.IsNullOrWhiteSpace(request.Email) ? null : request.Email.Trim();
        if (activateByEmail)
        {
            if (email is null || !new EmailAddressAttribute().IsValid(email))
                return Problem(statusCode: StatusCodes.Status400BadRequest, title: "必须提供有效的激活邮箱");
            if (!string.IsNullOrEmpty(request.Password) || !string.IsNullOrEmpty(request.UserName) || request.GrantAdminRole)
                return Problem(statusCode: StatusCodes.Status400BadRequest, title: "邮件激活由本人设置密码，激活后再授予管理员角色");
        }
        else if (AccountEmailLogin.UsesEmail(configuration, AccountAudience.Platform) ||
            AccountEmailLogin.Required(configuration, "panda-account-web") ||
            AccountEmailLogin.Required(configuration, FirstPartyClients.CloudConsoleWeb) ||
            AccountEmailLogin.Required(configuration, FirstPartyClients.PandamadeAdmin) ||
            AccountEmailLogin.Required(configuration, AccountEmailLogin.OasisSharedWeb) ||
            AccountEmailLogin.Required(configuration, AccountEmailLogin.DriveDesktop) ||
            AccountEmailLogin.Required(configuration, AccountEmailLogin.BambooWeb) ||
            AccountEmailLogin.Required(configuration, "panda-account-admin-web"))
        {
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "此实例需要使用邮件激活建号");
        }
        else if (string.IsNullOrWhiteSpace(request.UserName))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "用户名不能为空",
                detail: "必须提供 UserName。");
        }

        if (!TryReadDisplayName(request, out var displayName)) return InvalidDisplayName();

        var generated = string.IsNullOrEmpty(request.Password);
        var password = generated ? AdminPasswordGenerator.Generate() : request.Password!;

        var user = new PandaUser
        {
            Audience = !unified && request.GrantAdminRole ? AccountAudience.Platform : AccountAudience.Public,
            UserName = activateByEmail ? email : request.UserName.Trim(),
            Email = email,
            EmailConfirmed = false,
            EmailActivationPending = activateByEmail,
            RegisterChannel = RegisterChannel.Admin,
        };

        // Identity 负责规范化、唯一性校验与密码策略：任何失败都以 400 带回原始描述。
        await using (var accountCreation = await AccountSecurityTransaction.BeginAsync(db, cancellationToken))
        {
            var create = await userManager.CreateAsync(user, password);
            if (!create.Succeeded)
            {
                return Problem(statusCode: StatusCodes.Status400BadRequest, title: "建号失败",
                    detail: string.Join("; ", create.Errors.Select(error => error.Description)));
            }

            if (displayName is not null)
            {
                db.UserProfiles.Add(SelfProfileService.NewNamedProfile(user.Id, displayName, DateTimeOffset.UtcNow));
                await db.SaveChangesAsync(cancellationToken);
            }
            await accountCreation.CommitAsync(cancellationToken);
        }

        // 部分成功也要留痕：账号一旦建成即写入审计；授角色失败时明文初始密码不返回，
        // 响应里明确指引「重置密码」补救——审计缺失会让这条安全轨迹在第一次操作上就断链。
        string? roleGrantError = null;
        if (request.GrantAdminRole)
        {
            // 预检角色存在：AddToRoleAsync 对缺失角色抛 InvalidOperationException 而非返回失败结果。
            if (!await roleManager.RoleExistsAsync(PandaUser.AdminRole))
            {
                roleGrantError = "admin 角色不存在（种子未执行？）";
            }
            else
            {
                var grant = await userManager.AddToRoleAsync(user, PandaUser.AdminRole);
                if (!grant.Succeeded)
                {
                    roleGrantError = string.Join("; ", grant.Errors.Select(error => error.Description));
                }
            }
        }

        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserCreate, "user", user.Id,
                new
                {
                    userName = user.UserName,
                    generatedPassword = generated && !activateByEmail,
                    activateByEmail,
                    grantAdminRole = request.GrantAdminRole && roleGrantError is null,
                    roleGrantError,
                },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.created", user.Id,
            new { generatedPassword = generated && !activateByEmail, activateByEmail, grantAdminRole = request.GrantAdminRole && roleGrantError is null }), cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 创建了用户 {UserId}（{UserName}）。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName);

        if (roleGrantError is not null)
        {
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "账号已创建但授予管理员角色失败",
                detail: $"{roleGrantError}。账号已可用；明文初始密码未返回，请用「重置密码」重新生成，并稍后经角色管理补授。");
        }

        return Ok(new AdminCreateUserResponse(user.Id, user.UserName!, user.Email, generated && !activateByEmail ? password : null));
    }

    [HttpGet("{id}")]
    public Task<IActionResult> Detail(string id) => ReadDetailAsync(id, legacy: true);

    [HttpGet("~" + PandaAuthAdminApi.UserV2Template)]
    public Task<IActionResult> DetailV2(string id) => ReadDetailAsync(id, legacy: false);

    private async Task<IActionResult> ReadDetailAsync(string id, bool legacy)
    {
        var user = await userManager.FindByIdAsync(id);
        if (user is null) return NotFound();
        var profile = await ReadProfileAsync(user.Id, HttpContext.RequestAborted);
        Response.Headers.ETag = ProfileETag(user, profile);
        Response.Headers.CacheControl = "no-store";
        if (legacy) return Ok(await BuildDetailAsync(user, profile?.DisplayName));
        var roles = await userManager.GetRolesAsync(user);
        return Ok(new AdminUserDetailV2(
            user.Id, user.Email, user.EmailConfirmed, profile?.DisplayName, user.Status,
            [.. roles], user.LockoutEnd, user.AccessFailedCount, user.TwoFactorEnabled,
            user.RegisterChannel, user.CreatedAt, user.UpdatedAt));
    }

    /// <summary>冻结 / 解冻。幂等：状态未变化时不产生吊销与审计。冻结后该用户全部有效令牌即时吊销。</summary>
    [HttpPost("{id}/status")]
    public async Task<IActionResult> SetStatus(
        string id,
        [FromBody] AdminUserStatusRequest? request,
        CancellationToken cancellationToken)
    {
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.FindFirst(Claims.Subject)?.Value ?? string.Empty, MfaOperations.AdminSetStatus, id,
                new Dictionary<string, string?> { ["status"] = request?.Status.ToString() }, cancellationToken)
            is { } grantDenied)
        {
            return grantDenied;
        }
        // Deleted 是注销语义（软删除），不经本端点设置——注销走专门的 deactivate 端点（逐字确认）。
        if (request is null || request.Status is not (UserStatus.Active or UserStatus.Frozen))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "无效的状态变更",
                detail: "status 只接受 Active 或 Frozen。");
        }

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        // 封禁自冻结（含反向自解冻）：冻结自己是把自己锁在门外——冻结账号无法登录任何端点，
        // 解铃还须另一个管理员；与自重置封禁（ResetPassword）同一口径（2026-09-20 用户拍板）。
        var statusActorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.Equals(user.Id, statusActorId, StringComparison.Ordinal))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "不能变更自己的账号状态",
                detail: "冻结自己会把当前管理会话立即锁在门外，且冻结账号无法登录任何端点。");
        }

        if (user.Status == request.Status)
        {
            return Ok(await SummaryOf(user, cancellationToken));
        }

        var previous = user.Status;
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        user.Status = request.Status;
        user.SecurityStamp = Guid.NewGuid().ToString();
        user.UpdatedAt = DateTimeOffset.UtcNow;
        var update = await userManager.UpdateAsync(user);
        if (!update.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "状态更新失败",
                detail: string.Join("; ", update.Errors.Select(error => error.Description)));
        }

        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        var action = request.Status == UserStatus.Frozen ? AdminAuditAction.UserFreeze : AdminAuditAction.UserUnfreeze;
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, action, "user", user.Id,
                new { userName = user.UserName, from = previous.ToString(), to = request.Status.ToString() },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.status_changed", user.Id,
            new { from = previous.ToString(), to = request.Status.ToString() }), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 将用户 {UserId}（{UserName}）状态由 {Previous} 变更为 {Status}。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName, previous, request.Status);

        return Ok(await SummaryOf(user, cancellationToken));
    }

    /// <summary>
    /// 重置密码：不传 NewPassword 则服务端生成合规随机密码；明文仅本次响应返回一次。
    /// 成功后吊销该用户全部令牌并刷新安全戳（Cookie 会话随之失效）。
    /// </summary>
    [HttpPost("{id}/reset-password")]
    public async Task<IActionResult> ResetPassword(
        string id,
        [FromBody] AdminResetPasswordRequest? request,
        CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return AdminApiAuthorization.MfaRequired();

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        if (user.EmailActivationPending)
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "请由账号持有人完成邮件激活");

        // 封禁自重置：管理员重置自己的密码会跳过旧密码验证并强制下线自己（会话与令牌全部吊销），
        // 新密码只能靠响应卡片一次性带回——一旦没接住就被锁在门外。改自己的密码属自助流程
        // （旧密码验证），随 0.4 自助凭据管理交付（2026-09-19 用户拍板）。
        var actorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.Equals(user.Id, actorId, StringComparison.Ordinal))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "不能重置自己的密码",
                detail: "管理端重置会强制下线目标账号的全部会话（包括你当前的管理台会话）。修改自己的密码请使用自助改密流程。");
        }

        var generated = string.IsNullOrEmpty(request?.NewPassword);
        var password = generated ? AdminPasswordGenerator.Generate() : request!.NewPassword!;

        // Once a valid reset is accepted, finish its security side effects even if the browser
        // disconnects. Keep the user password, outstanding recovery proofs, token revocation and
        // audit rows in one database transaction where supported.
        cancellationToken.ThrowIfCancellationRequested();
        await using var transaction = db.Database.IsRelational()
            ? await db.Database.BeginTransactionAsync(cancellationToken)
            : null;

        var now = DateTimeOffset.UtcNow;
        var pendingPasswordResets = await db.PasswordResetRequests
            .Where(item => item.Purpose == PasswordResetPurpose.PasswordReset &&
                           item.SubjectId == user.Id && item.ConsumedAt == null)
            .ToListAsync(CancellationToken.None);
        foreach (var pending in pendingPasswordResets)
            pending.ConsumedAt = now;

        // ReplacePasswordAsync（新哈希+安全戳轮换）经 UserService 单次 SaveAsync 落库：
        // 密码策略校验先于任何写入，失败即零变更（不存在「已移除旧密码再回滚」的中间态）；
        // 并发冲突由 UserService 内部以重载-重试消化。
        var add = await userManager.ReplacePasswordAsync(user, password);
        if (!add.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "新密码不合规",
                detail: string.Join("; ", add.Errors.Select(error => error.Description)));
        }

        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: CancellationToken.None);
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserResetPassword, "user", user.Id,
                new { userName = user.UserName, generated }, HttpContext.Connection.RemoteIpAddress?.ToString()),
            CancellationToken.None);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.password_reset", user.Id, new { generated }), CancellationToken.None);
        if (transaction is not null) await transaction.CommitAsync(CancellationToken.None);
        logger.LogInformation(
            "管理员 {Actor} 重置了用户 {UserId}（{UserName}）的密码。", User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName);

        return Ok(new AdminResetPasswordResponse(password));
    }

    public sealed record ApplicationGrantRequest(string? ApplicationKey, bool? Enabled, long? ExpectedVersion);

    private bool MayManageGrants(string actor) => MayManageGrants(configuration, actor);

    internal static bool MayManageGrants(IConfiguration? configuration, string actor) =>
        !string.IsNullOrWhiteSpace(actor) &&
        configuration?["Auth:ApplicationGrants:Operators"]?.Split(',',
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Contains(actor, StringComparer.Ordinal) == true;

    // Before cutover, permit only individually approved first grants. Legacy
    // tokens must never manage grants after independent admission starts.
    internal static bool CanChangeGrant(IConfiguration? config, System.Security.Claims.ClaimsPrincipal actor,
        string target, string application, bool enabled, long version)
    {
        if (config is null || config.GetValue<bool>("IdentityWorkspace:EmailActivationUsers")) return false;
        var migration = config.GetValue<bool>("IdentityWorkspace:GrantMigrationOnly");
        var actions = config.GetValue<bool>("IdentityWorkspace:GrantActionsOnly");
        if (migration == actions) return false;
        if (application == ApplicationGrant.PandaMadeAdmin &&
            (!actions || !config.GetValue<bool>("Auth:ApplicationGrants:ManagePandaMadeAdmin") ||
             !AccountEmailLogin.Required(config, FirstPartyClients.PandamadeAdmin))) return false;
        if (application == ApplicationGrant.CloudConsole &&
            (!actions || !config.GetValue<bool>("Auth:ApplicationGrants:ManageCloudConsole") ||
             !AccountEmailLogin.Required(config, FirstPartyClients.CloudConsoleWeb))) return false;
        if (ApplicationGrantValidation.IdentityEnabled(config, PandaAuthAdminApi.ClientId))
            return actions && ApplicationGrantValidation.IdentityTicket(actor);
        return migration &&
            enabled && version == 0 && AccountAdmission.IsUnified(config) &&
            AccountEmailLogin.Required(config, "panda-account-admin-web") &&
            !actor.HasClaim(c => c.Type == ApplicationGrantValidation.VersionClaim) &&
            !config.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{ApplicationGrant.AccountAdmin}") &&
            !config.GetValue<bool>($"Auth:ApplicationGrants:Enforce:{ApplicationGrant.IdentityAdmin}") &&
            config[$"Auth:ApplicationGrants:Migration:{application}"]?.Split(',',
                StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Contains(target, StringComparer.Ordinal) == true;
    }

    [HttpGet("~" + PandaAuthAdminApi.UserApplicationGrantsTemplate)]
    public async Task<IActionResult> GetApplicationGrants(string id, CancellationToken ct)
    {
        if (!MayManageGrants(User.FindFirstValue(Claims.Subject) ?? "")) return StatusCode(StatusCodes.Status403Forbidden);
        if (!await db.Users.AnyAsync(u => u.Id == id, ct)) return NotFound();
        return Ok(await db.ApplicationGrants.AsNoTracking().Where(g => g.UserId == id)
            .OrderBy(g => g.ApplicationKey)
            .Select(g => new { g.ApplicationKey, g.Enabled, g.Version, g.GrantedAt, g.GrantedBy, g.RevokedAt, g.RevokedBy })
            .ToListAsync(ct));
    }

    [HttpPut("~" + PandaAuthAdminApi.UserApplicationGrantsTemplate)]
    public async Task<IActionResult> SetApplicationGrant(string id, [FromBody] ApplicationGrantRequest? request,
        CancellationToken ct)
    {
        var actorId = User.FindFirstValue(Claims.Subject) ?? "";
        if (configuration?.GetValue<bool>("IdentityWorkspace:SingleAdminMigration") == true ||
            !MayManageGrants(actorId) || actorId == id) return StatusCode(StatusCodes.Status403Forbidden);
        if (request?.ApplicationKey is not (ApplicationGrant.AccountAdmin or ApplicationGrant.IdentityAdmin or ApplicationGrant.CloudConsole or ApplicationGrant.PandaMadeAdmin) ||
            request.Enabled is not { } enabled || request.ExpectedVersion is not { } version || version < 0)
            return BadRequest();
        if (!CanChangeGrant(configuration, User, id, request.ApplicationKey, enabled, version))
            return StatusCode(StatusCodes.Status403Forbidden);
        var parameters = new Dictionary<string, string?>
        {
            ["applicationKey"] = request.ApplicationKey,
            ["enabled"] = enabled ? "true" : "false",
            ["expectedVersion"] = version.ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents, actorId,
                MfaOperations.AdminSetApplicationGrant, id, parameters, ct) is { } denied)
            return denied;

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, ct);
        foreach (var subject in new[] { actorId, id }.Order(StringComparer.Ordinal))
            await AccountSecurityTransaction.LockUserAsync(db, subject, ct);
        var actor = await userManager.FindByIdAsync(actorId);
        if (actor is not { EmailConfirmed: true } || !AccountSecurityVersion.Matches(User, actor) ||
            !await AdminApiAuthorization.CurrentActorAsync(actor, User, userManager,
                HttpContext.RequestServices.GetRequiredService<AccountAdmission>(), ct) ||
            !(await userManager.GetRolesAsync(actor)).Contains(PandaUser.AdminRole, StringComparer.OrdinalIgnoreCase))
            return StatusCode(StatusCodes.Status403Forbidden);
        if (!ApplicationGrantValidation.IdentityTicket(User))
        {
            var target = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == id, ct);
            if (target is not { Audience: AccountAudience.Platform } ||
                !CanChangeGrant(configuration, User, id, request.ApplicationKey, enabled, version) ||
                (request.ApplicationKey == ApplicationGrant.IdentityAdmin &&
                    !(await userManager.GetRolesAsync(target)).Contains(PandaUser.AdminRole, StringComparer.OrdinalIgnoreCase)))
                return StatusCode(StatusCodes.Status403Forbidden);
        }
        var store = HttpContext.RequestServices.GetRequiredService<ApplicationGrantStore>();
        var state = await store.ChangeAsync(id, request.ApplicationKey, enabled, version, actorId, ct);
        if (state is null) return Conflict();
        await transaction.CommitAsync(ct);
        return Ok(state);
    }

    [HttpGet("~" + PandaAuthAdminApi.UserPlatformAccessTemplate)]
    public async Task<IActionResult> GetPlatformAccess(string id, [FromServices] IConfiguration configuration)
    {
        if (!AccountAdmission.IsUnified(configuration))
            return NotFound();
        var user = await userManager.FindByIdAsync(id);
        return user is null ? NotFound() : Ok(new { enabled = user.Audience == AccountAudience.Platform });
    }

    [HttpPut("~" + PandaAuthAdminApi.UserPlatformAccessTemplate)]
    public async Task<IActionResult> SetPlatformAccess(
        string id, [FromBody] PlatformAccessRequest? request, [FromServices] IConfiguration configuration,
        CancellationToken cancellationToken)
    {
        if (!AccountAdmission.IsUnified(configuration))
            return NotFound();
        if (request?.Enabled is not { } enabled)
            return BadRequest();

        var actorId = User.FindFirst(Claims.Subject)?.Value ?? string.Empty;
        if (string.Equals(id, actorId, StringComparison.Ordinal))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "请由另一位管理员调整你的平台资格。");

        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents, actorId,
                MfaOperations.AdminSetPlatformAccess, id,
                new Dictionary<string, string?> { ["enabled"] = enabled ? "true" : "false" }, cancellationToken)
            is { } grantDenied)
            return grantDenied;

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        foreach (var accountId in new[] { actorId, id }.Order(StringComparer.Ordinal))
            await AccountSecurityTransaction.LockUserAsync(db, accountId, cancellationToken);

        var actor = await userManager.FindByIdAsync(actorId);
        if (actor is not { Status: UserStatus.Active, Audience: AccountAudience.Platform, EmailConfirmed: true } ||
            !AccountSecurityVersion.Matches(User, actor) || !AccountAdmission.MatchesPlatformVersion(actor, User) ||
            !(await userManager.GetRolesAsync(actor)).Contains(PandaUser.AdminRole, StringComparer.OrdinalIgnoreCase))
            return StatusCode(StatusCodes.Status403Forbidden);

        var target = await userManager.FindByIdAsync(id);
        if (target is null)
            return NotFound();
        if (DeletedGuard(target) is { } blocked)
            return blocked;

        var audience = enabled ? AccountAudience.Platform : AccountAudience.Public;
        if (target.Audience == audience)
            return Ok(new { enabled });

        target.Audience = audience;
        target.PlatformAccessVersion = checked(target.PlatformAccessVersion + 1);
        if (!(await userManager.UpdateAsync(target)).Succeeded)
            return Conflict();

        await audit.RecordAsync(
            AdminAuditing.Entry(User, AdminAuditAction.UserSetPlatformAccess, "user", target.Id, new { enabled },
                HttpContext.Connection.RemoteIpAddress?.ToString()), cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor("user.platform_access_changed", target.Id,
            new { enabled }), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return Ok(new { enabled });
    }

    public sealed record PlatformAccessRequest(bool? Enabled);

    /// <summary>
    /// 角色全量替换：Roles 即目标用户的完整角色集合。无变化时幂等（不吊销不审计）。
    /// 角色只写入访问令牌（AT 有效期 10 分钟），变更后吊销全部令牌保证即时生效。
    /// </summary>
    [HttpPut("{id}/roles")]
    public async Task<IActionResult> UpdateRoles(
        string id,
        [FromBody] AdminUserRolesRequest? request,
        CancellationToken cancellationToken)
    {
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.FindFirst(Claims.Subject)?.Value ?? string.Empty, MfaOperations.AdminUpdateRoles, id,
                new Dictionary<string, string?>
                {
                    // 角色集合按 Ordinal 排序后拼接：授权绑定的是集合内容，与请求里的顺序无关。
                    ["roles"] = request?.Roles is null
                        ? null
                        : string.Join(",", request.Roles.Order(StringComparer.Ordinal)),
                }, cancellationToken)
            is { } grantDenied)
        {
            return grantDenied;
        }
        return await ApplyRolesAsync(id, request, cancellationToken);
    }

    private async Task<IActionResult> ApplyRolesAsync(string id, AdminUserRolesRequest? request,
        CancellationToken cancellationToken, Guid? inlineOperation = null)
    {
        if (request?.Roles is null || request.Roles.Any(string.IsNullOrWhiteSpace))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "无效的角色集合",
                detail: "Roles 不能为空且不得包含空白项。");
        }

        // 比较口径与 Identity 一致（规范化后大小写不敏感）：否则「ADMIN」这类大小写变体
        // 会被误判为差异，把本应幂等的请求折进增删路径再撞上 AlreadyInRole 失败。
        var targetRoles = request.Roles
            .Select(role => role.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        foreach (var role in targetRoles)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                return Problem(statusCode: StatusCodes.Status400BadRequest, title: "未知角色",
                    detail: $"角色 {role} 不存在。");
            }
        }

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        // 封禁自降级：移除自己的 admin 角色后当前会话未必立刻失效（角色在 AT 里），
        // 但令牌一过期/一刷新即 403，解铃还须另一个管理员——与自冻结同一口径。
        var actorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.Equals(user.Id, actorId, StringComparison.Ordinal)
            && !targetRoles.Contains(PandaUser.AdminRole, StringComparer.OrdinalIgnoreCase))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "不能移除自己的管理员角色",
                detail: "移除后你的下一次令牌刷新将被拒绝，且无法再进入管理台。请由另一位管理员操作。");
        }

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, user.Id, cancellationToken);
        var currentRoles = await userManager.GetRolesAsync(user);
        var toAdd = targetRoles.Except(currentRoles, StringComparer.OrdinalIgnoreCase).ToArray();
        var toRemove = currentRoles.Except(targetRoles, StringComparer.OrdinalIgnoreCase).ToArray();
        if (toAdd.Length == 0 && toRemove.Length == 0)
        {
            return Ok(await DetailOf(user));
        }

        string? failure = null;
        foreach (var role in toAdd)
        {
            var add = await userManager.AddToRoleAsync(user, role);
            if (!add.Succeeded)
            {
                failure = $"授予角色 {role} 失败：{string.Join("; ", add.Errors.Select(error => error.Description))}";
                break;
            }
        }

        if (failure is null)
        {
            foreach (var role in toRemove)
            {
                var remove = await userManager.RemoveFromRoleAsync(user, role);
                if (!remove.Succeeded)
                {
                    failure = $"移除角色 {role} 失败：{string.Join("; ", remove.Errors.Select(error => error.Description))}";
                    break;
                }
            }
        }

        user.UpdatedAt = DateTimeOffset.UtcNow;
        if (failure is not null)
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "角色变更失败", detail: failure);
        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        var actualRoles = await userManager.GetRolesAsync(user);
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserUpdateRoles, "user", user.Id,
                inlineOperation.HasValue
                    ? (object)new { userName = user.UserName, from = currentRoles.ToArray(), to = actualRoles.ToArray(),
                        operationId = inlineOperation.Value, risk = "L2-B", method = MfaClaimTypes.Totp }
                    : new { userName = user.UserName, from = currentRoles.ToArray(), to = actualRoles.ToArray() },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.roles_changed", user.Id,
            new { from = currentRoles.ToArray(), to = actualRoles.ToArray() }), cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        logger.LogInformation(
            "管理员 {Actor} 将用户 {UserId}（{UserName}）的角色由 [{Previous}] 变更为 [{Current}]。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName,
            string.Join(",", currentRoles), string.Join(",", actualRoles));

        return Ok(await DetailOf(user));
    }

    /// <summary>
    /// 解锁：清除临时锁定与连续失败计数。幂等：未被锁定且无失败计数时不产生审计。
    /// 不吊销令牌——锁定只挡新登录，不使既有令牌失效，解锁亦然。
    /// </summary>
    [HttpPost("{id}/unlock")]
    public async Task<IActionResult> Unlock(string id, CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return AdminApiAuthorization.MfaRequired();

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        var lockedNow = user.LockoutEnd is { } lockoutEnd && lockoutEnd > DateTimeOffset.UtcNow;
        if (!lockedNow && user.AccessFailedCount == 0)
        {
            return Ok(await DetailOf(user));
        }

        var previousLockoutEnd = user.LockoutEnd;
        var previousFailedCount = user.AccessFailedCount;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        var clearLockout = await userManager.SetLockoutEndDateAsync(user, null);
        if (!clearLockout.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "解除锁定失败",
                detail: string.Join("; ", clearLockout.Errors.Select(error => error.Description)));
        }

        var resetCount = await userManager.ResetAccessFailedCountAsync(user);
        if (!resetCount.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "重置失败计数失败",
                detail: string.Join("; ", resetCount.Errors.Select(error => error.Description)));
        }

        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserUnlock, "user", user.Id,
                new { userName = user.UserName, previousLockoutEnd, previousFailedCount },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.unlocked", user.Id, new { previousLockoutEnd, previousFailedCount }), cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 解除了用户 {UserId}（{UserName}）的登录锁定。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName);

        return Ok(await DetailOf(user));
    }

    /// <summary>
    /// 独立踢下线：仅吊销该用户全部 OIDC 令牌（AT/RT 即时失效），不动账号状态/凭据/安全戳。
    /// 与冻结的吊销步骤同一通道（SessionSecurityService）；user.tokens_revoked 安全事件由
    /// TokenRevocationService 内部发出，此处不重复记录。契约正本见元仓 ADR 2026-10-11。
    /// </summary>
    [HttpPost("{id}/revoke-tokens")]
    public async Task<IActionResult> RevokeTokens(string id, CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return AdminApiAuthorization.MfaRequired();

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        // 自操作封禁：吊销自己的令牌等于踢掉当前管理台会话，自助登出已覆盖该需求
        //（与「不能变更自己的账号状态」同一口径，元仓 ADR 2026-10-11）。
        var actorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.Equals(user.Id, actorId, StringComparison.Ordinal))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "不能对自己执行踢下线",
                detail: "该操作会吊销你当前管理台会话的令牌。退出登录即可自助下线。");
        }

        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserRevokeTokens, "user", user.Id,
                new { userName = user.UserName },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 吊销了用户 {UserId}（{UserName}）的全部令牌。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName);

        return Ok(await DetailOf(user));
    }

    /// <summary>
    /// 在线会话只读视图：该用户全部 Valid 状态 refresh_token 令牌的投影（AT 10 分钟即亡，
    /// authorization code 同理，都不构成会话语义）。只读、无审计、无 MFA 门禁
    /// （与 List/Detail 口径一致）；已注销账号允许查看（只读不影响终态语义）。
    /// 投影刻意不含 Payload/ReferenceId——令牌句柄与密文不出服务端。契约正本见元仓 ADR 2026-10-11。
    /// </summary>
    [HttpGet("{id}/sessions")]
    public async Task<IActionResult> Sessions(string id, CancellationToken cancellationToken)
    {
        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        var sessions = await db.Set<OpenIddictEntityFrameworkCoreToken>()
            .AsNoTracking()
            .Where(token => token.Subject == id
                && token.Status == Statuses.Valid
                && token.Type == TokenTypeHints.RefreshToken)
            .OrderByDescending(token => token.CreationDate)
            .Select(token => new AdminUserSession(
                // OpenIddict 实体的 Id/Type 声明为 string?，DB 列实际 NOT NULL——空联合并满足 DTO 非空契约。
                token.Id ?? string.Empty,
                token.Application!.ClientId,
                token.Type ?? string.Empty,
                token.CreationDate,
                token.ExpirationDate))
            .ToListAsync(cancellationToken);

        return Ok(sessions);
    }

    [HttpPost("{id}/email-recovery")]
    public async Task<IActionResult> RequestEmailRecovery(string id, [FromBody] AdminEmailRecoveryRequest? request,
        [FromServices] AccountVerificationService verification, CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return AdminApiAuthorization.MfaRequired();
        if (!ModelState.IsValid) return ValidationProblem(ModelState);
        var email = request?.NewEmail?.Trim();
        if (string.IsNullOrEmpty(email) || !new EmailAddressAttribute().IsValid(email))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "请输入有效的新邮箱");

        var actorId = User.FindFirst(Claims.Subject)?.Value ?? string.Empty;
        if (string.Equals(id, actorId, StringComparison.Ordinal))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "请由另一位管理员发起恢复");

        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                actorId, MfaOperations.AdminRecoverEmail, id,
                new Dictionary<string, string?> { ["newEmail"] = email }, cancellationToken) is { } denied)
            return denied;

        var result = await verification.BeginAssistedEmailRecoveryAsync(id, email, cancellationToken);
        if (result.Error == AccountVerificationError.DeliveryUnavailable)
            return Problem(statusCode: StatusCodes.Status503ServiceUnavailable, title: "暂时无法发送恢复邮件");
        if (!result.Succeeded)
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "无法发起恢复，请核对账号和新邮箱");

        await audit.RecordAsync(AdminAuditing.Entry(User!, AdminAuditAction.UserEmailRecoveryRequested,
            "user", id, new { channel = "email" }, HttpContext.Connection.RemoteIpAddress?.ToString()), cancellationToken);
        return NoContent();
    }

    [HttpPatch("{id}/profile")]
    public async Task<IActionResult> UpdateProfile(
        string id,
        [FromBody] AdminUserProfileRequest? request,
        CancellationToken cancellationToken)
    {
        if (!AdminApiAuthorization.HasValidMfa(User)) return AdminApiAuthorization.MfaRequired();
        if (!ModelState.IsValid) return ValidationProblem(ModelState);

        if (request is null)
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "无效的资料变更",
                detail: "请求体不能为空。");
        }

        if (!TryReadDisplayName(request, out var displayName)) return InvalidDisplayName();

        if (request.Email is not null && string.IsNullOrWhiteSpace(request.Email))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "清空登录邮箱请使用 null");

        var ifMatch = Request.Headers.IfMatch;
        if (ifMatch.Count == 0)
            return Problem(statusCode: StatusCodes.Status428PreconditionRequired, title: "请先读取账号资料");
        if (ifMatch.Count != 1 || !EntityTagHeaderValue.TryParse(ifMatch[0], out var tag) ||
            tag.IsWeak || tag.Equals(EntityTagHeaderValue.Any))
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "资料版本无效");

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, id, cancellationToken);
        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        var profile = await ReadProfileAsync(id, cancellationToken);
        var expected = ProfileETag(user, profile);
        if (!string.Equals(tag.ToString(), expected, StringComparison.Ordinal))
            return Problem(statusCode: StatusCodes.Status412PreconditionFailed, title: "资料已更新，请重新核对并保存");

        var newEmail = request.Email is { } email ? email.Trim() : null;
        var emailChanged = request.HasEmail && !string.Equals(user.Email, newEmail, StringComparison.OrdinalIgnoreCase);
        if (emailChanged && (user.EmailActivationPending || AccountEmailLogin.ProtectsEmail(configuration, user)))
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "登录邮箱需要独立验证",
                detail: "请通过受保护的邮箱变更流程验证新地址。");
        var nicknameChanged = (request.HasDisplayName || request.HasNickname) &&
            !string.Equals(profile?.DisplayName, displayName, StringComparison.Ordinal);
        if (!emailChanged && !nicknameChanged)
        {
            await transaction.CommitAsync(cancellationToken);
            Response.Headers.ETag = expected;
            return Ok(await BuildDetailAsync(user, profile?.DisplayName));
        }

        if (emailChanged)
        {
            // 直写字段而非 SetEmailAsync：要同时覆盖「清空邮箱」（Email = null）这一分支。
            user.Email = newEmail;
            user.NormalizedEmail = newEmail is null ? null : userManager.NormalizeEmail(newEmail);
            user.EmailConfirmed = false;
        }

        user.SecurityStamp = Guid.NewGuid().ToString();
        user.UpdatedAt = DateTimeOffset.UtcNow;
        var update = await userManager.UpdateAsync(user);
        if (!update.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "资料更新失败",
                detail: string.Join("; ", update.Errors.Select(error => error.Description)));
        }

        if (nicknameChanged)
        {
            var previousRevision = profile?.Revision;
            profile ??= new UserProfile { UserId = id, Revision = "" };
            profile.DisplayName = displayName;
            var profiles = new SelfProfileService(db, securityEvents, TimeProvider.System);
            await profiles.PersistWriteAsync(new(profile, previousRevision), cancellationToken);
        }

        // Preserve administrator-initiated session revocation when account presentation changes.
        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserUpdateProfile, "user", user.Id,
                new { userName = user.UserName, emailChanged, nicknameChanged },
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.profile_updated", user.Id,
            new { emailChanged, nicknameChanged }), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 更新了用户 {UserId}（{UserName}）的资料（email={EmailChanged}, nickname={NicknameChanged}）。",
            User.FindFirst(Claims.Subject)?.Value, user.Id, user.UserName, emailChanged, nicknameChanged);

        Response.Headers.ETag = ProfileETag(user, profile);
        return Ok(await BuildDetailAsync(user, profile?.DisplayName));
    }

    /// <summary>
    /// 重置两步验证：本批不保留旧凭据；管理员明确解除 MFA 阻断并吊销令牌。
    /// </summary>
    [HttpPost("{id}/reset-2fa")]
    public async Task<IActionResult> ResetTwoFactor(string id, CancellationToken cancellationToken)
    {
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.FindFirst(Claims.Subject)?.Value ?? string.Empty, MfaOperations.AdminResetTwoFactor, id,
                null, cancellationToken)
            is { } grantDenied)
        {
            return grantDenied;
        }

        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (DeletedGuard(user) is { } blocked)
        {
            return blocked;
        }

        var actorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.IsNullOrEmpty(actorId) || string.Equals(actorId, user.Id, StringComparison.Ordinal))
        {
            return BadRequest(new { error = "管理员不能恢复自己的 MFA。" });
        }

        var now = DateTimeOffset.UtcNow;
        // 重置是一个整体：因子撤销、恢复码清空、安全戳轮换、令牌吊销必须同进同退。
        // 任一保存失败都不能返回 200——否则调用方会以为 MFA 已重置，实际旧因子仍有效。
        await using var transaction = db.Database.IsRelational()
            ? await db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        // Enrollment may be committing a replacement pending factor. Lock before reading
        // the factor set so a successful reset cannot miss that in-flight factor.
        await AccountSecurityTransaction.LockUserAsync(db, user.Id, cancellationToken);
        user.TwoFactorEnabled = false;
        foreach (var factor in await db.TotpFactors.Where(item => item.UserId == user.Id && item.RevokedAt == null).ToListAsync(cancellationToken)) factor.RevokedAt = now;

        // 恢复码是独立的 step-up 凭据：因子撤销后必须整体作废，不能留下“旧码仍可过 8 小时门禁”的尾巴。
        var recoveryCodes = await db.MfaRecoveryCodes
            .Where(code => code.UserId == user.Id)
            .ToListAsync(cancellationToken);
        db.MfaRecoveryCodes.RemoveRange(recoveryCodes);

        var stamp = await userManager.UpdateSecurityStampAsync(user);
        if (!stamp.Succeeded)
        {
            if (transaction is not null) await transaction.RollbackAsync(cancellationToken);
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "重置两步验证失败",
                detail: string.Join("; ", stamp.Errors.Select(error => error.Description)));
        }

        db.MfaRecoveryEvents.Add(new MfaRecoveryEvent
        {
            ActorUserId = actorId,
            TargetUserId = user.Id,
            Reason = MfaRecoveryEvent.AdminResetReason,
            AuthenticationMethod = MfaClaimTypes.Totp,
            CreatedAt = now,
        });
        await db.SaveChangesAsync(cancellationToken);
        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        if (transaction is not null) await transaction.CommitAsync(cancellationToken);

        await audit.RecordAsync(AdminAuditing.Entry(User!, AdminAuditAction.UserResetTwoFactor, "user", user.Id, new { recovery = true }, HttpContext.Connection.RemoteIpAddress?.ToString()), cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.mfa_reset", user.Id, new { recovery = true }), cancellationToken);
        return Ok(await DetailOf(user));
    }

    /// <summary>
    /// 注销（软删除，终态）：不经 SetStatus——注销是高危不可逆操作，必须逐字回填目标标识确认。
    /// 注销后账号无法登录、全部令牌吊销；本批无恢复端点（恢复属未来需求）。
    /// </summary>
    [HttpPost("{id}/deactivate")]
    public Task<IActionResult> Deactivate(
        string id,
        [FromBody] AdminDeactivateRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is { ConfirmUserId: not null, ConfirmUserName: not null })
            return Task.FromResult<IActionResult>(Problem(
                statusCode: StatusCodes.Status400BadRequest, title: "仅接受一个账号确认值"));
        var byId = request?.ConfirmUserId is not null;
        return DeactivateAccountAsync(id, byId ? request?.ConfirmUserId : request?.ConfirmUserName,
            byId, legacyResponse: true, cancellationToken);
    }

    [HttpPost("~" + PandaAuthAdminApi.UserDeactivateV2Template)]
    public Task<IActionResult> DeactivateV2(string id, [FromBody] AdminDeactivateV2Request? request, CancellationToken ct)
    {
        if (!ModelState.IsValid) return Task.FromResult<IActionResult>(ValidationProblem(ModelState));
        if (string.IsNullOrEmpty(request?.ConfirmUserId))
            return Task.FromResult<IActionResult>(Problem(statusCode: StatusCodes.Status400BadRequest, title: "必须提供确认账号 ID"));
        return DeactivateAccountAsync(id, request.ConfirmUserId, byId: true, legacyResponse: false, ct);
    }

    private async Task<IActionResult> DeactivateAccountAsync(
        string id, string? confirmation, bool byId, bool legacyResponse, CancellationToken cancellationToken)
    {
        var confirmationKey = byId ? "confirmUserId" : "confirmUserName";
        if (await MfaOperationGrantGate.ConsumeAsync(this, grants, securityEvents,
                User.FindFirst(Claims.Subject)?.Value ?? string.Empty, MfaOperations.AdminDeactivate, id,
                new Dictionary<string, string?> { [confirmationKey] = confirmation }, cancellationToken)
            is { } grantDenied)
        {
            return grantDenied;
        }
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, id, cancellationToken);
        var user = await userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound();
        }

        if (string.IsNullOrEmpty(confirmation) ||
            !string.Equals(confirmation, byId ? user.Id : user.UserName, StringComparison.Ordinal))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest,
                title: byId ? "确认账号 ID 不匹配" : "确认用户名不匹配",
                detail: "注销为不可恢复操作，必须原样提供目标账号的确认值。");
        }

        // 封禁自注销：注销账号无法登录任何端点——把自己锁死在门外，解铃须直接改库。
        var actorId = User.FindFirst(Claims.Subject)?.Value;
        if (string.Equals(user.Id, actorId, StringComparison.Ordinal))
        {
            return Problem(statusCode: StatusCodes.Status400BadRequest, title: "不能注销自己的账号",
                detail: "注销后该账号无法登录任何端点，包括你当前的管理台会话。");
        }

        if (user.Status == UserStatus.Deleted)
        {
            return legacyResponse ? Ok(await DetailOf(user)) : NoContent();
        }

        var previous = user.Status;
        user.Status = UserStatus.Deleted;
        user.SecurityStamp = Guid.NewGuid().ToString();
        user.UpdatedAt = DateTimeOffset.UtcNow;
        var update = await userManager.UpdateAsync(user);
        if (!update.Succeeded)
        {
            return Problem(statusCode: StatusCodes.Status500InternalServerError, title: "注销失败",
                detail: string.Join("; ", update.Errors.Select(error => error.Description)));
        }

        await sessionSecurity.RevokeUserAuthorizationsAsync(user.Id, cancellationToken: cancellationToken);
        object details = legacyResponse
            ? new { userName = user.UserName, from = previous.ToString() }
            : new { from = previous.ToString() };
        await audit.RecordAsync(
            AdminAuditing.Entry(User!, AdminAuditAction.UserDeactivate, "user", user.Id, details,
                HttpContext.Connection.RemoteIpAddress?.ToString()),
            cancellationToken);
        await securityEvents.RecordAsync(SecurityEventEntryFor(
            "user.deactivated", user.Id, new { from = previous.ToString() }), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        logger.LogInformation(
            "管理员 {Actor} 注销了账号 {UserId}。",
            User.FindFirst(Claims.Subject)?.Value, user.Id);

        return legacyResponse ? Ok(await DetailOf(user)) : NoContent();
    }

    /// <summary>
    /// 终态守卫：已注销（Deleted）账号拒绝一切账号级变更（状态/资料/角色/解锁/凭据）——
    /// 否则一次解冻误点就能「复活」账号，绕过注销端点的逐字确认门禁。
    /// Deactivate 端点刻意不经此守卫：它自己依赖「已注销 → 幂等返回」语义。
    /// </summary>
    private IActionResult? DeletedGuard(PandaUser user)
        => user.Status == UserStatus.Deleted
            ? Problem(statusCode: StatusCodes.Status400BadRequest, title: "账号已注销",
                detail: "注销为终态，不可再变更；恢复须直接操作数据库。")
            : null;

    private Task<UserProfile?> ReadProfileAsync(string userId, CancellationToken cancellationToken)
        => db.UserProfiles.AsNoTracking().SingleOrDefaultAsync(row => row.UserId == userId, cancellationToken);

    private static string ProfileETag(PandaUser user, UserProfile? profile)
    {
        var representation = JsonSerializer.SerializeToUtf8Bytes(new[] { user.Id, user.ConcurrencyStamp, profile?.Revision });
        return "\"" + Convert.ToHexStringLower(SHA256.HashData(representation)) + "\"";
    }

    private async Task<AdminUserDetail> DetailOf(PandaUser user)
        => await BuildDetailAsync(user, await userManager.GetDisplayNameAsync(user.Id));

    private async Task<AdminUserDetail> BuildDetailAsync(PandaUser user, string? displayName)
    {
        var roles = await userManager.GetRolesAsync(user);
        return new AdminUserDetail(
            user.Id, user.UserName!, user.Email, user.EmailConfirmed, displayName, user.Status,
            [.. roles], user.LockoutEnd, user.AccessFailedCount, user.TwoFactorEnabled,
            user.RegisterChannel, user.CreatedAt, user.UpdatedAt);
    }

    private async Task<AdminUserSummary> SummaryOf(PandaUser user, CancellationToken cancellationToken)
    {
        var displayName = await userManager.GetDisplayNameAsync(user.Id, cancellationToken);
        return new(user.Id, user.UserName!, user.Email, displayName, user.Status, user.CreatedAt) { DisplayName = displayName };
    }

    private static bool TryReadDisplayName(AdminDisplayNameRequest request, out string? result)
    {
        result = null;
        try
        {
            var displayName = request.DisplayName is { } name ? SelfProfileInput.NormalizeDisplayName(name) : null;
            var nickname = request.Nickname is { } legacy ? SelfProfileInput.NormalizeDisplayName(legacy) : null;
            result = request.HasDisplayName ? displayName : nickname;
            return !request.HasDisplayName || !request.HasNickname || string.Equals(displayName, nickname, StringComparison.Ordinal);
        }
        catch (ProfileInputException)
        {
            return false;
        }
    }

    private ObjectResult InvalidDisplayName()
        => Problem(statusCode: StatusCodes.Status400BadRequest, title: "显示名无效",
            detail: "显示名须包含 1–80 个 Unicode 字符。兼容昵称字段必须与显示名一致。");

    private SecurityEventEntry SecurityEventEntryFor(string eventType, string userId, object? metadata)
        => new(
            eventType,
            userId,
            User.FindFirst(Claims.Subject)?.Value,
            "user",
            userId,
            User.FindFirst(MfaClaimTypes.Method)?.Value,
            metadata,
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            Request.Headers.UserAgent.ToString(),
            HttpContext.TraceIdentifier);
}
