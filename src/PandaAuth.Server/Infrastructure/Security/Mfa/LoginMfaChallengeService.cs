using PandaAuth.Server.Features.Account;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Infrastructure.Security.Mfa;

public sealed record LoginMfaChallenge(string UserId, string SecurityStamp, DateTimeOffset IssuedAt, string? EnrollmentReturnUrl = null, long EnrollmentRevision = 0, AccountAudience? Audience = null, long PlatformAccessVersion = 0, string? ReturnUrl = null, bool EmailLogin = false)
{
    public string? PublicClient { get; init; }

    internal bool Allows(PandaUser user, LoginSessionService sessions) =>
        (PublicClient is null || (Audience == AccountAudience.Public && EmailLogin && sessions.UsesPublicSso(PublicClient))) &&
        sessions.Allows(user, Audience ?? user.Audience) &&
        ((Audience ?? user.Audience) != AccountAudience.Platform || PlatformAccessVersion == user.PlatformAccessVersion);
}

/// <summary>
/// 登录路径 MFA 挑战的 pending 状态：密码验证通过但尚未完成第二因子时签发的自包含受保护 cookie。
/// 不携带任何已认证身份——IDP 登录 cookie 只在断言成功后才签发；断言端点只认本 cookie 定位用户，
/// 绝不接受请求体指定 subject。绑定签发时的安全戳：挑战窗口内密码被重置/因子被治理即失效（fail-closed）。
/// 短 TTL + 成功即清除 + 新登录覆盖，防重放不依赖数据库状态。
/// </summary>
public sealed class LoginMfaChallengeService(IDataProtectionProvider protection, TimeProvider clock)
{
    public const string CookieName = "PandaAuth.LoginMfaChallenge.v1";

    /// <summary>挑战有效期：窗口内未完成断言即回到登录页重新认证。</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    // A PKCE authorization return URL can push the protected payload over
    // the browser's per-cookie limit. Protect the entire ticket before splitting.
    private static readonly ChunkingCookieManager Cookies = new();

    private static readonly JsonSerializerOptions PayloadOptions = new(JsonSerializerDefaults.General);

    private readonly IDataProtector _protector =
        protection.CreateProtector("PandaAuth.LoginMfaChallenge.v1");

    public void Issue(HttpContext context, string userId, string securityStamp, AccountAudience? audience = null,
        long platformAccessVersion = 0, string? returnUrl = null, bool emailLogin = false, string? publicClient = null)
        => Issue(context, new LoginMfaChallenge(userId, securityStamp, clock.GetUtcNow(), Audience: audience,
            PlatformAccessVersion: platformAccessVersion, ReturnUrl: returnUrl, EmailLogin: emailLogin) { PublicClient = publicClient });

    internal void IssueEnrollment(HttpContext context, string userId, string securityStamp, string returnUrl, long revision,
        AccountAudience? audience = null, long platformAccessVersion = 0, bool emailLogin = false, string? publicClient = null)
        => Issue(context, new LoginMfaChallenge(userId, securityStamp, clock.GetUtcNow(), returnUrl, revision,
            audience, platformAccessVersion, EmailLogin: emailLogin) { PublicClient = publicClient });

    private void Issue(HttpContext context, LoginMfaChallenge challenge)
    {
        var payload = _protector.Protect(JsonSerializer.Serialize(challenge, PayloadOptions));
        if (AccountEntryFlow.Current(context) is { } entry)
        {
            entry.Mfa = payload;
            return;
        }
        Cookies.AppendResponseCookie(context, CookieName, payload, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = challenge.EnrollmentReturnUrl is not null || context.Request.IsHttps,
            MaxAge = Lifetime,
            Expires = clock.GetUtcNow().Add(Lifetime),
            Path = "/account",
            IsEssential = true,
        });
    }

    /// <summary>读取并校验 pending 挑战；cookie 缺失、无法解保护或超期均返回 null（fail-closed）。</summary>
    public LoginMfaChallenge? Read(HttpContext context)
    {
        var payload = AccountEntryFlow.Current(context) is { } entry ? entry.Mfa : Cookies.GetRequestCookie(context, CookieName);
        if (string.IsNullOrEmpty(payload))
            return null;
        LoginMfaChallenge? challenge;
        try
        {
            challenge = JsonSerializer.Deserialize<LoginMfaChallenge>(_protector.Unprotect(payload), PayloadOptions);
        }
        catch (Exception exception) when (
            exception is System.Security.Cryptography.CryptographicException or JsonException)
        {
            return null;
        }
        if (challenge is null ||
            !Guid.TryParse(challenge.UserId, out _) ||
            string.IsNullOrEmpty(challenge.SecurityStamp) ||
            clock.GetUtcNow() - challenge.IssuedAt > Lifetime)
        {
            return null;
        }
        return challenge;
    }

    public void Clear(HttpContext context)
    {
        if (AccountEntryFlow.Current(context) is { } entry)
        {
            entry.Mfa = null;
            return;
        }
        Cookies.DeleteCookie(context, CookieName, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = context.Request.IsHttps,
            Path = "/account",
        });
    }
}
