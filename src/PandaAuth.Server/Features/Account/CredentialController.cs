using PandaAuth.Server.Infrastructure.Security.Mfa;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Shared;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

/// <summary>
/// 自助凭据管理：邮箱确认、更换邮箱、密码恢复与已登录改密。
/// 与登录共用 ~/account 前缀、限流器与审计风格；三条匿名/认证路径全部有防枚举与频控。
/// </summary>
[Route("~/account")]
public sealed class CredentialController(
    UserService userManager,
    LoginSessionService signInManager,
    LoginRateLimiter loginRateLimiter,
    MfaService mfa,
    AccountVerificationService verification,
    IEmailSender emailSender,
    ITokenRevoker tokenRevoker,
    SecurityEventWriter securityEvents,
    SessionSecurityService sessionSecurity,
    IPwnedPasswordChecker pwnedPasswords,
    ILogger<CredentialController> logger,
    AccountSecurityNotices? notices = null) : Controller
{
    /// <summary>忘记密码：存在与否都走同一签发路径、回同一句话。</summary>
    [HttpGet("~/account/entry/forgot-password")]
    [HttpGet("~/account/entry/recovery")]
    [AccountEntryStep]
    public IActionResult EntryRecovery() => View();

    [HttpPost("~/account/entry/forgot-password")]
    [ValidateAntiForgeryToken]
    [AccountEntryStep]
    public Task<IActionResult> EntryForgotPassword([Bind("Email")] ForgotPasswordViewModel model, CancellationToken ct) =>
        ForgotPassword(model, ct);

    [HttpPost("~/account/entry/recovery")]
    [ValidateAntiForgeryToken]
    [AccountEntryStep]
    public Task<IActionResult> EntryResetPassword([Bind("Token,NewPassword")] ResetPasswordViewModel model, CancellationToken ct)
    {
        ModelState.Remove(nameof(ResetPasswordViewModel.Email));
        return ResetPassword(new ResetPasswordViewModel
        {
            Email = AccountEntryFlow.Current(HttpContext)!.Address!, Token = model.Token, NewPassword = model.NewPassword
        }, ct);
    }

    [HttpGet("forgot-password")]
    [HttpGet("public/forgot-password")]
    [HttpGet("activate")]
    public IActionResult ForgotPassword(string? returnUrl = null)
    {
        var prefix = RecoveryPrefix();
        return View(new ForgotPasswordViewModel { ReturnUrl = NormalizeLocalReturnUrl(returnUrl) });
    }

    [HttpPost("forgot-password")]
    [HttpPost("public/forgot-password")]
    [HttpPost("activate")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ForgotPassword(ForgotPasswordViewModel model, CancellationToken cancellationToken)
    {
        var prefix = RecoveryPrefix();
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var email = model.Email.Trim();
        var returnUrl = NormalizeLocalReturnUrl(model.ReturnUrl);
        var activation = IsActivation();
        var next = activation ? "/account/complete-activation" : prefix + "/reset-password";
        var info = activation ? "如果该账号等待激活，请查收邮件中的一次性令牌。" : RecoveryMessage;
        using var ipLease = AttemptRecoveryByIp(prefix);
        if (AccountEntryFlow.Current(HttpContext) is { } entry)
        {
            if (ipLease.IsAcquired)
                await verification.BeginPasswordResetAsync(email, cancellationToken, RecoveryAudience(prefix));
            entry.Address = email;
            return LocalRedirect(entry.Path = "/recovery");
        }
        if (!ipLease.IsAcquired)
        {
            // 限流命中与成功发出同形（同一跳转、同一提示），不暴露差异。
            TempData[RecoveryKey(prefix, "ResetEmail")] = email;
            TempData[RecoveryKey(prefix, "ReturnUrl")] = returnUrl;
            TempData[RecoveryKey(prefix, "Info")] = info;
            return LocalRedirect(next);
        }

        if (activation)
            await verification.BeginActivationAsync(email, cancellationToken);
        else
            await verification.BeginPasswordResetAsync(email, cancellationToken, RecoveryAudience(prefix));

        // 中性完成后直接带邮箱进重置页（PRG：刷新/回退不重复发信）。
        // ReturnUrl（发起方授权上下文）随 TempData 与表单隐藏字段双层携带，重置完成后回原发起方。
        TempData[RecoveryKey(prefix, "ResetEmail")] = email;
        TempData[RecoveryKey(prefix, "ReturnUrl")] = returnUrl;
        TempData[RecoveryKey(prefix, "Info")] = info;
        return LocalRedirect(next);
    }

    [HttpGet("reset-password")]
    [HttpGet("public/reset-password")]
    [HttpGet("complete-activation")]
    public IActionResult ResetPassword()
    {
        var prefix = RecoveryPrefix();
        var email = TempData[RecoveryKey(prefix, "ResetEmail")] as string ?? string.Empty;
        if (TempData[RecoveryKey(prefix, "Info")] is string info)
        {
            ViewData["Info"] = info;
        }

        return View(new ResetPasswordViewModel { Email = email, ReturnUrl = NormalizeLocalReturnUrl(TempData[RecoveryKey(prefix, "ReturnUrl")] as string) });
    }

    [HttpPost("reset-password")]
    [HttpPost("public/reset-password")]
    [HttpPost("complete-activation")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ResetPassword(ResetPasswordViewModel model, CancellationToken cancellationToken)
    {
        var prefix = RecoveryPrefix();
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var email = model.Email.Trim();
        using var ipLease = AttemptRecoveryByIp(prefix);
        if (!ipLease.IsAcquired)
        {
            return ViewWithError(model, "尝试过于频繁，请稍后再试。");
        }

        // 泄露密码检测在令牌消费之前：命中即拒绝且不烧掉一次性令牌。
        var pwned = await pwnedPasswords.CheckAsync(model.NewPassword, cancellationToken);
        if (pwned.Rejected)
        {
            return ViewWithError(model, pwned.Outcome == PwnedPasswordOutcome.Breached
                ? "该密码出现在已知泄露库中，请更换新密码。"
                : "暂时无法核验密码安全性，请稍后再试。");
        }

        var activation = IsActivation();
        var outcome = activation
            ? await verification.ConsumeActivationAsync(email, model.Token, model.NewPassword, cancellationToken, RecordProofAsync)
            : await verification.ConsumePasswordResetAsync(email, model.Token, model.NewPassword, cancellationToken,
                RecordProofAsync, RecoveryAudience(prefix));

        async Task RecordProofAsync(string userId, CancellationToken token)
        {
            await tokenRevoker.RevokeUserTokensAsync(userId, cancellationToken: token);
            await securityEvents.RecordAsync(new SecurityEventEntry(
                activation ? "user.email_activated" : "user.password_reset",
                userId, null, "user", userId, "email_token",
                new { source = activation ? "admin_invitation" : "forgot_password" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), HttpContext.TraceIdentifier), token);
        }
        if (!outcome.Succeeded)
        {
            return ViewWithError(model, outcome.Error == AccountVerificationError.PasswordPolicy
                ? "新密码不合规。"
                : "令牌错误、已使用或已过期。");
        }

        if (activation)
        {
            TempData["Notice"] = "账号已激活，请使用邮箱和新密码登录。";
            if (BrowserLogin.IsRecoveryLogin(Request, model.ReturnUrl)) return LocalRedirect(model.ReturnUrl!);
            var activated = await userManager.FindByIdAsync(outcome.SecurityEvent!.SubjectId);
            return RedirectToAction(activated?.Audience == AccountAudience.Public ? "PublicLogin" : "Login", "Account",
                new { returnUrl = NormalizeLocalReturnUrl(model.ReturnUrl) });
        }

        logger.LogInformation("用户通过邮箱恢复重置密码 userId={UserId}", outcome.SecurityEvent!.SubjectId);

        // 重置成功通知（尽力而为）：账号持有人有权知道凭据刚被换过——受害者（令牌被钓鱼/邮箱被劫持）
        // 凭此接管。通知失败只记日志：重置本身已完成，不能因通道故障回滚或卡住流程。
        try
        {
            await emailSender.SendPasswordResetNoticeAsync(email, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogError("密码重置通知发送失败");
        }

        if (AccountEntryFlow.Current(HttpContext) is { } entry)
        {
            entry.Address = null;
            return LocalRedirect(entry.Path = "/login");
        }
        TempData["Notice"] = "密码已重置，请使用新密码登录。";
        if (BrowserLogin.IsRecoveryLogin(Request, model.ReturnUrl)) return LocalRedirect(model.ReturnUrl!);
        return RedirectToAction(RecoveryAudience(prefix) == AccountAudience.Public ? "PublicLogin" : "Login", "Account",
            new { returnUrl = NormalizeLocalReturnUrl(model.ReturnUrl) });
    }

    [HttpGet("recover-email")]
    public IActionResult RecoverEmail()
    {
        Response.Headers.CacheControl = "no-store";
        return View(new AssistedEmailRecoveryViewModel());
    }

    [HttpPost("recover-email")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> RecoverEmail(AssistedEmailRecoveryViewModel model, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        if (!ModelState.IsValid) return View(model);
        using var ipLease = AttemptRecoveryByIp("/account");
        if (!ipLease.IsAcquired)
            return ViewWithError(model, "尝试过于频繁，请稍后再试。");

        var outcome = await verification.ConsumeAssistedEmailRecoveryAsync(model.NewEmail, model.Proof, cancellationToken,
            beforeCommit: async (userId, ct) =>
            {
                await tokenRevoker.RevokeUserTokensAsync(userId, cancellationToken: ct);
                await securityEvents.RecordAsync(new SecurityEventEntry(
                    "user.email_recovered", userId, null, "user", userId, "email_token", null,
                    HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                    HttpContext.TraceIdentifier), ct);
            });
        if (!outcome.Succeeded)
        {
            ModelState.Remove(nameof(model.Proof));
            return ViewWithError(new AssistedEmailRecoveryViewModel { NewEmail = model.NewEmail }, "恢复令牌无效、已过期或新邮箱不可用。");
        }

        var user = await userManager.FindByIdAsync(outcome.SecurityEvent!.SubjectId);
        TempData["Notice"] = "登录邮箱已更新，请重新登录。";
        return RedirectToAction(user?.Audience == AccountAudience.Public ? "PublicLogin" : "Login", "Account");
    }

    private string RecoveryPrefix()
    {
        var prefix = AccountEntryFlow.Current(HttpContext) is not null || Request.Path.StartsWithSegments("/account/public") ? "/account/public" : "/account";
        ViewData["RecoveryPrefix"] = prefix;
        ViewData["Activation"] = IsActivation();
        if (RecoveryAudience(prefix) == AccountAudience.Public)
            ViewData["PublicIdentityName"] = "Panda Labs";
        return prefix;
    }

    private static AccountAudience RecoveryAudience(string prefix) =>
        prefix == "/account/public" ? AccountAudience.Public : AccountAudience.Platform;

    private bool IsActivation()
    {
        var path = new PathString(Request.Path.Value?.TrimEnd('/'));
        return path == "/account/activate" || path == "/account/complete-activation";
    }

    private string RecoveryKey(string prefix, string key) =>
        IsActivation() ? "Activation" + key :
        RecoveryAudience(prefix) == AccountAudience.Public ? "Public" + key : key;

    private RateLimitLease AttemptRecoveryByIp(string prefix)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        if (RecoveryAudience(prefix) == AccountAudience.Public)
            return loginRateLimiter.AttemptPublicLoginByIp(ip);
        return loginRateLimiter.AttemptByIp(ip);
    }

    private const string RecoveryMessage = "如果该邮箱存在可恢复的账号，恢复令牌已发送，请查收（20 分钟内有效）。";

    [Authorize]
    [HttpGet("confirm-email")]
    public IActionResult ConfirmEmail() => View(new ConfirmEmailViewModel());

    [Authorize]
    [HttpPost("send-email-confirmation")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SendEmailConfirmation(CancellationToken cancellationToken)
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        await verification.BeginEmailConfirmationAsync(user.Id, cancellationToken);
        TempData["Info"] = "如果账号邮箱尚未确认，确认令牌已发送。";
        return RedirectToAction(nameof(ConfirmEmail));
    }

    [Authorize]
    [HttpPost("confirm-email")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ConfirmEmail(ConfirmEmailViewModel model, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid) return View(model);
        var user = await userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var result = await verification.ConsumeEmailConfirmationAsync(user.Id, model.Token, cancellationToken);
        if (!result.Succeeded) return ViewWithError(model, "令牌错误、已使用或已过期。");
        TempData["Notice"] = "邮箱已确认。";
        return RedirectToAction("Login", "Account");
    }

    [Authorize(AuthenticationSchemes = LoginSessionService.PublicScheme)]
    [HttpGet("public/change-email")]
    public IActionResult PublicChangeEmail([FromServices] IAntiforgery antiforgery, string? subject = null, string? source = null)
    {
        if (CredentialPanelRequest) return ChangeEmail(antiforgery);
        if (!MatchesPublicCredentialSubject(subject)) return Conflict();
        Response.Headers.CacheControl = "no-store";
        return View(nameof(ChangeEmail), new ChangeEmailViewModel { TargetSubject = subject, FromProfile = source == "profile" });
    }

    [Authorize(AuthenticationSchemes = LoginSessionService.PublicScheme)]
    [HttpPost("public/change-email")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> PublicChangeEmail(ChangeEmailViewModel model, CancellationToken cancellationToken)
        => CredentialPanelRequest || MatchesPublicCredentialSubject(model.TargetSubject)
            ? BeginEmailChangeAsync(model, LoginSessionService.PublicScheme, cancellationToken)
            : Task.FromResult<IActionResult>(Conflict());

    [Authorize(AuthenticationSchemes = LoginSessionService.PublicScheme)]
    [HttpPost("public/confirm-email-change")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> PublicConfirmEmailChange(ConfirmEmailChangeViewModel model, CancellationToken cancellationToken)
        => CredentialPanelRequest || MatchesPublicCredentialSubject(model.TargetSubject)
            ? CompleteEmailChangeAsync(model, LoginSessionService.PublicScheme, cancellationToken)
            : Task.FromResult<IActionResult>(Conflict());

    [Authorize]
    [HttpGet("~" + PandaAuthProfileApi.HostedSecurityMfa + "/credentials/change-email")]
    public IActionResult HostedChangeEmail([FromServices] IAntiforgery antiforgery) => ChangeEmail(antiforgery);

    [Authorize]
    [HttpPost("~" + PandaAuthProfileApi.HostedSecurityMfa + "/credentials/change-email")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> HostedChangeEmail(ChangeEmailViewModel model, CancellationToken ct) =>
        BeginEmailChangeAsync(model, HostedSecurityHandoff.Current(HttpContext).Scheme, ct);

    [Authorize]
    [HttpPost("~" + PandaAuthProfileApi.HostedSecurityMfa + "/credentials/confirm-email-change")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> HostedConfirmEmailChange(ConfirmEmailChangeViewModel model, CancellationToken ct) =>
        CompleteEmailChangeAsync(model, HostedSecurityHandoff.Current(HttpContext).Scheme, ct);

    private bool MatchesPublicCredentialSubject(string? subject)
        => !string.IsNullOrEmpty(subject)
            && string.Equals(User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value, subject, StringComparison.Ordinal);

    [Authorize]
    [HttpGet("change-email")]
    public IActionResult ChangeEmail([FromServices] IAntiforgery antiforgery, string? returnUrl = null)
    {
        Response.Headers.CacheControl = "no-store";
        if (CredentialPanelRequest)
            return Json(new { token = antiforgery.GetAndStoreTokens(HttpContext).RequestToken });
        return View(new ChangeEmailViewModel { ReturnUrl = NormalizeLocalReturnUrl(returnUrl) });
    }

    [Authorize]
    [HttpPost("change-email")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> ChangeEmail(ChangeEmailViewModel model, CancellationToken cancellationToken)
        => BeginEmailChangeAsync(model, LoginSessionService.Scheme, cancellationToken);

    private async Task<IActionResult> BeginEmailChangeAsync(
        ChangeEmailViewModel model, string scheme, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid) return CredentialPanelError(model, "invalid_input");
        var user = await userManager.GetUserAsync(User);
        if (user is null) return CredentialPanelRequest ? Unauthorized() : Challenge();
        if (CredentialPanelRequest && !MatchesCredentialPanelSubject(user.Id))
            return StatusCode(409, new { error = "session_changed" });
        if (!user.EmailConfirmed) return CredentialPanelError(model, "email_unconfirmed", "请先确认当前邮箱。");
        var check = await signInManager.CheckPasswordSignInAsync(user, model.CurrentPassword, lockoutOnFailure: true);
        if (!check.Succeeded) return CredentialPanelError(model, "password_invalid", "当前密码不正确。");
        var enrolled = await mfa.HasVerifiableFactorAsync(check.User!.Id, cancellationToken);
        if (enrolled && await CheckCredentialFactorAsync(check.User, model.TotpCode, model, cancellationToken) is { } denied)
            return denied;
        var outcome = await verification.BeginEmailChangeAsync(check.User.Id, model.NewEmail, cancellationToken, totpVerified: enrolled);
        if (outcome.Error == AccountVerificationError.TooManyAttempts && CredentialPanelRequest)
            return StatusCode(StatusCodes.Status429TooManyRequests, new { error = "rate_limited" });
        if (!outcome.Succeeded) return CredentialPanelError(model, "email_unavailable", "无法变更邮箱，请检查目标地址。");
        if (CredentialPanelRequest) return NoContent();
        if (scheme == LoginSessionService.PublicScheme)
        {
            Response.Headers.CacheControl = "no-store";
            ModelState.Clear();
            return View(nameof(ConfirmEmailChange), new ConfirmEmailChangeViewModel
            {
                NewEmail = model.NewEmail.Trim(),
                FromProfile = model.FromProfile,
                TargetSubject = user.Id,
            });
        }
        TempData["PendingEmail"] = model.NewEmail;
        TempData["ReturnUrl"] = NormalizeLocalReturnUrl(model.ReturnUrl);
        return RedirectToAction(nameof(ConfirmEmailChange));
    }

    [Authorize]
    [HttpGet("confirm-email-change")]
    public IActionResult ConfirmEmailChange()
        => View(new ConfirmEmailChangeViewModel
        {
            NewEmail = TempData["PendingEmail"] as string ?? string.Empty,
            ReturnUrl = NormalizeLocalReturnUrl(TempData["ReturnUrl"] as string),
        });

    [Authorize]
    [HttpPost("confirm-email-change")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> ConfirmEmailChange(
        ConfirmEmailChangeViewModel model, CancellationToken cancellationToken)
        => CompleteEmailChangeAsync(model, LoginSessionService.Scheme, cancellationToken);

    private async Task<IActionResult> CompleteEmailChangeAsync(
        ConfirmEmailChangeViewModel model, string scheme, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid) return CredentialPanelError(model, "invalid_input");
        var user = await userManager.GetUserAsync(User);
        if (user is null) return CredentialPanelRequest ? Unauthorized() : Challenge();
        if (CredentialPanelRequest && !MatchesCredentialPanelSubject(user.Id))
            return StatusCode(409, new { error = "session_changed" });
        var oldEmail = user.Email;
        var outcome = await verification.ConsumeEmailChangeAsync(
            user.Id, model.NewEmail, model.Token, cancellationToken, currentToken: model.CurrentToken,
            beforeCommit: (userId, token) =>
                sessionSecurity.RevokeUserAuthorizationsAsync(userId, cancellationToken: token));
        if (!outcome.Succeeded) return CredentialPanelError(model, "token_invalid", "令牌错误、已使用或已过期。");
        await signInManager.SignOutAsync(HttpContext, scheme);
        if (!string.IsNullOrWhiteSpace(oldEmail))
        {
            try { await emailSender.SendEmailChangeNoticeAsync(oldEmail, cancellationToken); }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogError("旧邮箱变更通知发送失败");
            }
        }
        if (CredentialPanelRequest) return NoContent();
        if (scheme == LoginSessionService.PublicScheme)
        {
            Response.Headers.CacheControl = "no-store";
            return View("PublicEmailChanged", model.FromProfile);
        }
        return Redirect(NormalizeLocalReturnUrl(model.ReturnUrl));
    }

    // Me and the legacy pages use the same credential actions and antiforgery policy.
    private bool CredentialPanelRequest => Request.Headers.Accept.ToString() == "application/json";

    private bool MatchesCredentialPanelSubject(string userId)
        => Request.Headers.TryGetValue("X-Panda-Account-Subject", out var values)
            && values.Count == 1 && string.Equals(values[0], userId, StringComparison.Ordinal);

    private async Task<IActionResult?> CheckCredentialFactorAsync(
        PandaUser user, string? code, object model, CancellationToken cancellationToken)
    {
        using var ip = loginRateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var account = loginRateLimiter.AttemptMfaChallengeByUser(user.Id);
        if (!ip.IsAcquired || !account.IsAcquired)
            return StatusCode(StatusCodes.Status429TooManyRequests, new { error = "rate_limited" });
        if (code is not { Length: 6 } || !await mfa.VerifyAsync(user.Id, code, cancellationToken))
            return CredentialPanelError(model, "totp_invalid", "请输入验证器中最新的动态码。");
        return null;
    }

    private IActionResult CredentialPanelError(object model, string code, string? message = null)
    {
        if (CredentialPanelRequest) return BadRequest(new { error = code });
        if (message is not null) ModelState.AddModelError(string.Empty, new AccountPageText(Request).T(message));

        return model switch
        {
            ChangeEmailViewModel => View(nameof(ChangeEmail), model),
            ConfirmEmailChangeViewModel => View(nameof(ConfirmEmailChange), model),
            _ => View(model),
        };
    }

    [Authorize(AuthenticationSchemes = LoginSessionService.PublicScheme)]
    [HttpGet("public/change-password")]
    public IActionResult PublicChangePassword([FromServices] IAntiforgery antiforgery) =>
        CredentialPanelRequest ? ChangePassword(antiforgery) : NotFound();

    [Authorize(AuthenticationSchemes = LoginSessionService.PublicScheme)]
    [HttpPost("public/change-password")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> PublicChangePassword(ChangePasswordViewModel model, CancellationToken cancellationToken) =>
        CredentialPanelRequest ? ChangePassword(model, cancellationToken) : Task.FromResult<IActionResult>(NotFound());

    /// <summary>自助改密（已登录，IDP Cookie）：旧密码验证 + 新密码；成功后吊销全部令牌并登出。</summary>
    [Authorize]
    [HttpGet("change-password")]
    [HttpGet("~" + PandaAuthProfileApi.HostedSecurityMfa + "/credentials/change-password")]
    public IActionResult ChangePassword([FromServices] IAntiforgery antiforgery, string? returnUrl = null)
    {
        Response.Headers.CacheControl = "no-store";
        if (CredentialPanelRequest)
            return Json(new { token = antiforgery.GetAndStoreTokens(HttpContext).RequestToken });
        return View(new ChangePasswordViewModel { ReturnUrl = NormalizeLocalReturnUrl(returnUrl) });
    }

    [Authorize]
    [HttpPost("change-password")]
    [HttpPost("~" + PandaAuthProfileApi.HostedSecurityMfa + "/credentials/change-password")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model, CancellationToken cancellationToken)
    {
        model = new ChangePasswordViewModel
        {
            CurrentPassword = model.CurrentPassword,
            TotpCode = model.TotpCode,
            NewPassword = model.NewPassword,
            ReturnUrl = NormalizeLocalReturnUrl(model.ReturnUrl),
        };

        if (!ModelState.IsValid)
        {
            return CredentialPanelError(model, "invalid_input");
        }

        var user = await userManager.GetUserAsync(User);
        if (user is null)
        {
            return CredentialPanelRequest ? Unauthorized() : Challenge();
        }

        if (CredentialPanelRequest && !MatchesCredentialPanelSubject(user.Id))
            return StatusCode(409, new { error = "session_changed" });

        var check = await signInManager.CheckPasswordSignInAsync(user, model.CurrentPassword, lockoutOnFailure: true);
        if (!check.Succeeded)
        {
            return CredentialPanelError(model, "password_invalid", "当前密码不正确。");
        }

        // CheckPasswordSignInAsync can retry after a concurrency conflict. From this point on
        // every mutation must use its reloaded entity, not the pre-check instance.
        user = check.User!;
        if (!user.EmailConfirmed) return CredentialPanelError(model, "email_unconfirmed", "请先确认当前邮箱。");

        var enrolled = await mfa.HasVerifiableFactorAsync(check.User!.Id, cancellationToken);
        if (enrolled && await CheckCredentialFactorAsync(check.User, model.TotpCode, model, cancellationToken) is { } denied)
            return denied;
        // 泄露密码检测：通过当前密码核验后、写入前执行。
        var pwned = await pwnedPasswords.CheckAsync(model.NewPassword, cancellationToken);
        if (pwned.Rejected)
        {
            return pwned.Outcome == PwnedPasswordOutcome.Breached
                ? CredentialPanelError(model, "password_breached", "该密码出现在已知泄露库中，请更换新密码。")
                : CredentialPanelError(model, "password_check_unavailable", "暂时无法核验密码安全性，请稍后再试。");
        }

        // ReplacePasswordAsync（哈希+安全戳）经 UserService 的单次 SaveAsync 落库：
        // 策略校验在写库之前，失败即零变更；并发冲突路径由 UserService 内部重试消化。
        await using var transaction = await AccountSecurityTransaction.BeginAsync(userManager.Store, cancellationToken);
        var changed = await userManager.ReplacePasswordAsync(user, model.NewPassword);
        if (!changed.Succeeded)
        {
            return CredentialPanelError(model, "password_policy", string.Join("；", changed.Errors.Select(error => error.Description)));
        }

        await tokenRevoker.RevokeUserTokensAsync(user.Id, cancellationToken: cancellationToken);
        await securityEvents.RecordAsync(new SecurityEventEntry(
            "user.password_changed", user.Id, user.Id, "user", user.Id, "password",
            null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
            HttpContext.TraceIdentifier), cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        var hosted = Request.Path.StartsWithSegments(PandaAuthProfileApi.HostedSecurityMfa)
            ? HostedSecurityHandoff.Current(HttpContext) : null;
        var browserScheme = hosted?.Scheme ?? (Request.Path.StartsWithSegments("/account/public")
            ? LoginSessionService.PublicScheme : LoginSessionService.Scheme);
        await signInManager.SignOutAsync(HttpContext, browserScheme);
        logger.LogInformation("用户自助修改密码 userId={UserId}（已吊销旧凭据）", user.Id);
        if (notices is not null) await notices.SendAsync(user, AccountNotice.PasswordChanged);

        if (CredentialPanelRequest && hosted is not null && hosted.Subject == user.Id &&
            Request.Headers.Origin.ToString() == "https://account.pandacloud.cc" &&
            hosted.Location.StartsWith("https://account.pandacloud.cc/me/security#state=", StringComparison.Ordinal) &&
            HttpContext.RequestServices.GetRequiredService<IConfiguration>().GetValue<bool>("Profile:PasswordSessionRenewal"))
        {
            var audience = browserScheme == LoginSessionService.PublicScheme ? AccountAudience.Public : AccountAudience.Platform;
            var emailLogin = hosted.Ticket.Principal.HasClaim(AccountEmailLogin.Evidence, "true");
            if (enrolled)
                await signInManager.SignInWithMfaAsync(HttpContext, user, MfaClaimTypes.Totp, audience, emailLogin);
            else
                await signInManager.SignInAsync(HttpContext, user, false, audience, emailLogin);
            Response.Headers.CacheControl = "no-store";
            return Ok(new { state = new Uri(hosted.Location).Fragment["#state=".Length..] });
        }

        if (CredentialPanelRequest) return NoContent();

        TempData["Notice"] = "密码已修改，请使用新密码重新登录。";
        return RedirectToAction("Login", "Account");
    }

    /// <summary>
    /// 带 model 重渲染：保留已填字段（邮箱/ReturnUrl/令牌），用户改掉错误项即可重试，
    /// 不必整段重抄。令牌一并回显属可接受权衡——失败路径未消费令牌（消费即成功），
    /// 回显只省重抄、不放大滥用面；密码字段由 password 输入遮蔽。
    /// </summary>
    private IActionResult ViewWithError(object model, string message)
    {
        ModelState.AddModelError(string.Empty, new AccountPageText(Request).T(message));
        return View(model);
    }

    private static string NormalizeLocalReturnUrl(string? returnUrl)
        => !string.IsNullOrWhiteSpace(returnUrl)
            && returnUrl.StartsWith('/')
            && !returnUrl.StartsWith("//")
            && !returnUrl.StartsWith("/\\")
            ? returnUrl
            : "/";
}
