using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Management;

/// <summary>
/// Management API 用户只读查询（M0）：Bearer M2M 令牌 + mgmt.users.read scope + panda-mgmt-api audience。
/// 与 admin BFF 数据 API 的区别：公开可达、按 scope 授权、零凭据字段、无会话/step-up 语义；
/// 用户写操作不在此面（仍走 admin BFF 人工通道）。
/// </summary>
[ApiController]
[Route(PandaAuthMgmtApi.UsersRoute)]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme, Policy = MgmtApiAuthorization.UsersReadPolicy)]
public sealed class ManagementUsersController(UserService userManager, ManagementRateLimiter rateLimiter) : ControllerBase
{
    internal const string PresentationClientsKey = "Auth:Mgmt:AccountPresentationClients";

    private const int DefaultPageSize = 20;
    private const int MaxPageSize = 100;

    /// <summary>分页查询：按用户名/邮箱模糊搜索（与 admin 列表同一规范化口径）；响应零凭据字段。</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] string? query,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        CancellationToken cancellationToken)
    {
        if (EnforceReadLimit() is { } limited) return limited;

        var pageNumber = Math.Max(page ?? 1, 1);
        var size = Math.Clamp(pageSize ?? DefaultPageSize, 1, MaxPageSize);

        var users = userManager.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(query))
        {
            // 与 admin 列表一致：按规范化列 UpperInvariant 大小写不敏感搜索。
            var normalized = query.Trim().ToUpperInvariant();
            users = users.Where(user =>
                user.NormalizedUserName!.Contains(normalized)
                || (user.NormalizedEmail != null && user.NormalizedEmail.Contains(normalized)));
        }

        var total = await users.CountAsync(cancellationToken);
        var items = await users
            .OrderByDescending(user => user.CreatedAt)
            .Skip(PaginationOffset.Calculate(pageNumber, size))
            .Take(size)
            .Select(user => new ManagementUserSummary(
                user.Id, user.UserName!, user.Email, null, user.Status, user.CreatedAt))
            .ToListAsync(cancellationToken);

        return Ok(new AdminPageResult<ManagementUserSummary>(items, total, pageNumber, size));
    }

    [HttpGet("~" + PandaAuthMgmtApi.UsersV2Route)]
    public async Task<IActionResult> ListV2(
        [FromQuery(Name = "query")] string? accountQuery,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromServices] PandaAuthDbContext db,
        [FromServices] IConfiguration configuration,
        CancellationToken cancellationToken)
    {
        if (EnforceReadLimit() is { } limited) return limited;

        var pageNumber = Math.Max(page ?? 1, 1);
        var size = Math.Clamp(pageSize ?? DefaultPageSize, 1, MaxPageSize);
        var clientClaims = User.FindAll(Claims.ClientId).ToArray();
        var canReadDisplayName = User.HasClaim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Machine)
            && clientClaims.Length == 1
            && configuration[PresentationClientsKey]?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Contains(clientClaims[0].Value, StringComparer.Ordinal) == true;
        var users = userManager.Users.AsNoTracking().Select(user => new
        {
            User = user,
            DisplayName = canReadDisplayName
                ? db.UserProfiles.Where(profile => profile.UserId == user.Id)
                    .Select(profile => profile.DisplayName).FirstOrDefault()
                : null,
        });
        if (!string.IsNullOrWhiteSpace(accountQuery))
        {
            var input = accountQuery.Trim();
            var normalized = input.ToUpperInvariant();
            users = users.Where(row => row.User.Id == input
                || (row.User.NormalizedEmail != null && row.User.NormalizedEmail.Contains(normalized))
                || (row.DisplayName != null && row.DisplayName.ToUpper().Contains(normalized)));
        }

        var total = await users.CountAsync(cancellationToken);
        var items = await users
            .OrderByDescending(row => row.User.CreatedAt)
            .ThenBy(row => row.User.Id)
            .Skip(PaginationOffset.Calculate(pageNumber, size))
            .Take(size)
            .Select(row => new ManagementUserSummaryV2(
                row.User.Id, row.User.Email, row.DisplayName, row.User.Status, row.User.CreatedAt))
            .ToListAsync(cancellationToken);
        return Ok(new AdminPageResult<ManagementUserSummaryV2>(items, total, pageNumber, size));
    }

    private IActionResult? EnforceReadLimit()
    {
        var decision = rateLimiter.CheckRead(
            ManagementRateLimiterPrincipals.GetClientId(User),
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return decision.Allowed ? null : this.TooManyRequests(decision);
    }

}

internal sealed record ManagementUserSummary(
    string Id, string UserName, string? Email, string? Nickname, UserStatus Status, DateTimeOffset CreatedAt);
