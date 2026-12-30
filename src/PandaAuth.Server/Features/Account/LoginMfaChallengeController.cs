using PandaAuth.Server.Infrastructure.Messaging;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Account;

/// <summary>
/// 登录路径 MFA 挑战入口（2026-09-30 拍板；AUTH-DELIVERY-002 起挑战因子=TOTP/恢复码）。
/// 用户身份只取自 pending 挑战 cookie——它在密码验证通过后、已有可验证因子时签发，
/// 且绑定签发时的安全戳；绝不接受请求体指定 subject。断言成功才签发携带
/// amr/panda_mfa_at 的 IDP 登录 cookie（SignInWithMfaAsync）。
/// Passkey 退役后，仅剩退役 passkey 且无恢复码的账号在此页明确阻塞（不静默降级为仅密码）。
/// </summary>
[AllowAnonymous]
[Route("~/account/mfa/challenge")]
public sealed class LoginMfaChallengeController(
    UserService users,
    MfaService mfa,
    LoginSessionService sessions,
    LoginMfaChallengeService challenges,
    LoginRateLimiter loginRateLimiter,
    SecurityEventWriter? securityEvents = null,
    AccountSecurityNotices? notices = null) : Controller
{
    [HttpGet("~/account/entry/verify")]
    [AccountEntryStep]
    public Task<IActionResult> EntryVerify(CancellationToken ct) => Index("/login", ct);

    [HttpPost("~/account/entry/verify")]
    [ValidateAntiForgeryToken]
    [AccountEntryStep]
    public Task<IActionResult> EntryVerify([FromForm] string? code, CancellationToken ct) =>
        Request.Form["EntryAction"] == "recovery"
            ? AssertRecoveryCode(new LoginMfaChallengeRecoveryRequest { Code = code ?? "" }, ct)
            : AssertTotp(new LoginMfaChallengeTotpRequest { Code = code ?? "" }, ct);

    private IActionResult Expired()
    {
        if (AccountEntryFlow.Current(HttpContext) is not { } entry) return Redirect("/account/login");
        if (HttpMethods.IsGet(Request.Method)) return StatusCode(StatusCodes.Status410Gone);
        entry.Mfa = null;
        return LocalRedirect(entry.Path = "/login");
    }

    [HttpGet]
    public async Task<IActionResult> Index(string? returnUrl, CancellationToken cancellationToken)
    {
        var challenge = challenges.Read(HttpContext);
        var user = await ResolveChallengeUserAsync(challenge, cancellationToken);
        if (user is null)
        {
            return Expired();
        }
        returnUrl = challenge!.ReturnUrl ?? returnUrl;
        var model = await ChallengeModelAsync(user.Id, returnUrl, cancellationToken);
        if (!model.HasTotp && !model.HasRecoveryCodes)
        {
            // Retired factors cannot satisfy MFA. Block when recovery is also unavailable.
            challenges.Clear(HttpContext);
            return View("Blocked", model);
        }
        return View("Index", model);
    }

    [HttpPost("totp")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> AssertTotp(
        LoginMfaChallengeTotpRequest request, CancellationToken cancellationToken)
    {
        var challenge = challenges.Read(HttpContext);
        var user = await ResolveChallengeUserAsync(challenge, cancellationToken);
        if (user is null)
        {
            return Expired();
        }
        var returnUrl = challenge!.ReturnUrl ?? request.ReturnUrl;
        if (!ModelState.IsValid || string.IsNullOrWhiteSpace(request.Code))
        {
            return await ChallengeViewAsync(user.Id, returnUrl, "请输入验证码。");
        }
        if (!TryAcquireRateLimit(user.Id, out var error))
        {
            return await ChallengeViewAsync(user.Id, returnUrl, error);
        }
        if (!await mfa.VerifyAsync(user.Id, request.Code.Trim(), cancellationToken))
        {
            await RecordSecurityEventAsync("login.mfa_challenge_failed", user.Id, MfaClaimTypes.Totp, cancellationToken);
            return await ChallengeViewAsync(user.Id, returnUrl, "验证码错误、已过期或已被使用。");
        }
        await CompleteChallengeAsync(user, challenge, MfaClaimTypes.Totp, cancellationToken);
        return BrowserLogin.Complete(this, returnUrl);
    }

    /// <summary>恢复码挑战：单次消费，成功即签入（amr=recovery_code）；Passkey 退役后的存量账号自救通道。</summary>
    [HttpPost("recovery")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> AssertRecoveryCode(
        LoginMfaChallengeRecoveryRequest request, CancellationToken cancellationToken)
    {
        var challenge = challenges.Read(HttpContext);
        var user = await ResolveChallengeUserAsync(challenge, cancellationToken);
        if (user is null)
        {
            return Expired();
        }
        var returnUrl = challenge!.ReturnUrl ?? request.ReturnUrl;
        if (!ModelState.IsValid || string.IsNullOrWhiteSpace(request.Code))
        {
            return await ChallengeViewAsync(user.Id, returnUrl, "请输入恢复码。");
        }
        if (!TryAcquireRateLimit(user.Id, out var error))
        {
            return await ChallengeViewAsync(user.Id, returnUrl, error);
        }
        if (!await mfa.ConsumeRecoveryCodeAsync(user.Id, request.Code.Trim(), cancellationToken))
        {
            await RecordSecurityEventAsync("login.mfa_challenge_failed", user.Id, MfaClaimTypes.RecoveryCode, cancellationToken);
            return await ChallengeViewAsync(user.Id, returnUrl, "恢复码无效或已使用。");
        }
        if (notices is not null) await notices.SendAsync(user, AccountNotice.RecoveryCodeUsed);
        await CompleteChallengeAsync(user, challenge, MfaClaimTypes.RecoveryCode, cancellationToken);
        return BrowserLogin.Complete(this, returnUrl);
    }

    /// <summary>从 pending 挑战 cookie 解析用户：cookie 无效/过期、用户不存在、非活跃或安全戳已变都视为挑战失效。</summary>
    private async Task<PandaUser?> ResolveChallengeUserAsync(LoginMfaChallenge? challenge, CancellationToken cancellationToken)
    {
        if (challenge is null || challenge.EnrollmentReturnUrl is not null)
        {
            challenges.Clear(HttpContext);
            return null;
        }
        var user = await users.FindByIdAsync(challenge.UserId);
        if (user is null || user.Status != UserStatus.Active ||
            string.IsNullOrEmpty(user.SecurityStamp) || user.SecurityStamp != challenge.SecurityStamp ||
            !challenge.Allows(user, sessions))
        {
            challenges.Clear(HttpContext);
            return null;
        }
        return user;
    }

    private async Task<bool> HasRecoveryCodesAsync(string userId, CancellationToken cancellationToken)
        => await mfa.HasRecoveryCodesAsync(userId, cancellationToken);

    private bool TryAcquireRateLimit(string userId, out string error)
    {
        using var ipLease = loginRateLimiter.AttemptMfaChallengeByIp(
            HttpContext.Connection.RemoteIpAddress?.ToString());
        using var userLease = loginRateLimiter.AttemptMfaChallengeByUser(userId);
        if (ipLease.IsAcquired && userLease.IsAcquired)
        {
            error = string.Empty;
            return true;
        }
        error = "尝试过于频繁，请稍后再试。";
        return false;
    }

    private async Task CompleteChallengeAsync(PandaUser user, LoginMfaChallenge challenge, string method, CancellationToken cancellationToken)
    {
        await sessions.CompleteLoginAsync(HttpContext, user, challenge.Audience ?? user.Audience, challenge.EmailLogin,
            method, publicClient: challenge.PublicClient);
        challenges.Clear(HttpContext);
        await RecordSecurityEventAsync("login.mfa_challenge_succeeded", user.Id, method, cancellationToken);
    }

    /// <summary>断言失败后重绘挑战页；因子可用性按当前实际状态重查，避免把不存在的因子入口展示给用户。</summary>
    private async Task<IActionResult> ChallengeViewAsync(string userId, string? returnUrl, string? message = null)
    {
        if (message is not null) ModelState.AddModelError(string.Empty, new AccountPageText(Request).T(message));
        return View("Index", await ChallengeModelAsync(userId, returnUrl, HttpContext.RequestAborted));
    }

    private async Task<LoginMfaChallengeViewModel> ChallengeModelAsync(
        string userId, string? returnUrl, CancellationToken cancellationToken)
    {
        var factors = await mfa.ListFactorsAsync(userId, cancellationToken);
        return new LoginMfaChallengeViewModel
        {
            ReturnUrl = SafeReturnUrl(returnUrl),
            HasTotp = factors.Any(factor => factor.Type == "totp"),
            HasRecoveryCodes = await HasRecoveryCodesAsync(userId, cancellationToken),
        };
    }

    private string SafeReturnUrl(string? returnUrl) => Url.IsLocalUrl(returnUrl) ? returnUrl! : "/me/";

    private Task RecordSecurityEventAsync(
        string eventType, string userId, string authenticationMethod, CancellationToken cancellationToken)
        => securityEvents is null
            ? Task.CompletedTask
            : securityEvents.RecordAsync(new SecurityEventEntry(
                eventType,
                userId,
                userId,
                "user",
                userId,
                authenticationMethod,
                null,
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(),
                HttpContext.TraceIdentifier), cancellationToken);
}
