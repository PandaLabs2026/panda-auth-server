using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using PandaAuth.Shared;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;

namespace PandaAuth.Server.Features.Account;

[Route("~/account")]
public sealed class AccountController(
    UserService userManager,
    LoginSessionService signInManager,
    LoginRateLimiter loginRateLimiter,
    LoginAuditWriter loginAudit,
    IPasswordHasher passwordHasher,
    DummyPasswordHash dummyPasswordHash,
    IOptions<AuthOptions> authOptions,
    MfaService? mfa = null,
    LoginMfaChallengeService? loginMfaChallenges = null,
    SecurityEventWriter? securityEvents = null,
    TenantTotpPolicyService? tenantTotp = null) : Controller
{
    /// <summary>dummy 校验用的占位用户；Argon2 校验只依赖哈希与口令，不读取该实例的状态。</summary>
    private static readonly PandaUser DummyUser = new();

    [HttpGet("~/account/entry/entry-error")]
    [HttpGet("~/account/entry/login")]
    [AccountEntryStep]
    public IActionResult EntryLogin() => View();

    [HttpPost("~/account/entry/entry-error")]
    [HttpPost("~/account/entry/login")]
    [ValidateAntiForgeryToken]
    [AccountEntryStep]
    public Task<IActionResult> EntryLogin([Bind("UserName,Password", Prefix = "Entry")] LoginViewModel model, CancellationToken ct)
    {
        var entry = AccountEntryFlow.Current(HttpContext)!;
        return Login(new LoginViewModel
        {
            UserName = model.UserName, Password = model.Password, Continuation = entry.Continuation
        }, ct);
    }

    [HttpGet("login")]
    public async Task<IActionResult> Login(string? returnUrl = null, string? continuation = null)
    {
        if (continuation is null)
            return LoginPage(returnUrl, User.Identity?.IsAuthenticated == true, AccountAudience.Platform);

        if (EmailLoginContinuation.IsEmail(continuation))
        {
            var flow = EmailLoginContinuation.Read(HttpContext, continuation);
            if (flow is null || !Url.IsLocalUrl(flow.ReturnUrl)) return BadRequest();
            return LoginPage(flow.ReturnUrl, false, flow.Audience, continuation);
        }
        if (ReadPublicContinuation(continuation) is not { } publicReturnUrl)
            return BadRequest();
        return LoginPage(publicReturnUrl,
            (await HttpContext.AuthenticateAsync(LoginSessionService.PublicScheme)).Succeeded, AccountAudience.Public, continuation);
    }

    [HttpGet("public/login")]
    public async Task<IActionResult> PublicLogin(string? returnUrl = null) =>
        LoginPage(returnUrl, (await HttpContext.AuthenticateAsync(LoginSessionService.PublicScheme)).Succeeded, AccountAudience.Public);

    private string? ReadPublicContinuation(string continuation)
    {
        if (AccountEntryFlow.Current(HttpContext) is null && !AccountAdmission.IsUnified(HttpContext.RequestServices.GetService<IConfiguration>()))
            return null;
        var returnUrl = PublicLoginContinuation.Read(HttpContext, continuation);
        return Url.IsLocalUrl(returnUrl) ? returnUrl : null;
    }

    private IActionResult LoginPage(string? returnUrl, bool authenticated, AccountAudience audience, string? continuation = null)
    {
        if (authenticated)
            return BrowserLogin.Complete(this, returnUrl);

        // 自助重置/改密（CredentialController）完成后跳转回来时带一次性提示。
        if (TempData["Notice"] is string notice)
        {
            ViewData["Notice"] = notice;
        }

        ViewData["EmailLogin"] = EmailLoginContinuation.IsEmail(continuation) || UsesEmailLogin(audience, continuation);
        ViewData["PublicLogin"] = audience == AccountAudience.Public;
        return View(nameof(Login), new LoginViewModel { ReturnUrl = returnUrl, Continuation = continuation });
    }

    [HttpPost("login")]
    [HttpPost("login/email")]
    [ActionName("LoginPost")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> Login(LoginViewModel model, CancellationToken cancellationToken)
    {
        if (model.Continuation is null)
            return SignInAccountAsync(model, AccountAudience.Platform, cancellationToken);
        if (EmailLoginContinuation.IsEmail(model.Continuation))
        {
            var flow = EmailLoginContinuation.Read(HttpContext, model.Continuation);
            if (flow is null || !Url.IsLocalUrl(flow.ReturnUrl))
                return Task.FromResult<IActionResult>(BadRequest());
            ModelState.Remove(nameof(LoginViewModel.ReturnUrl));
            model.ReturnUrl = flow.ReturnUrl;
            return SignInAccountAsync(model, flow.Audience, cancellationToken, flow);
        }
        if (ReadPublicContinuation(model.Continuation) is not { } returnUrl)
            return Task.FromResult<IActionResult>(BadRequest());

        // Only the protected value may supply the public authorization return URL.
        ModelState.Remove(nameof(LoginViewModel.ReturnUrl));
        model.ReturnUrl = returnUrl;
        return SignInAccountAsync(model, AccountAudience.Public, cancellationToken);
    }

    [HttpPost("public/login")]
    [HttpPost("public/login/email")]
    [ActionName("PublicLoginPost")]
    [ValidateAntiForgeryToken]
    public Task<IActionResult> PublicLogin(LoginViewModel model, CancellationToken cancellationToken) =>
        SignInAccountAsync(model, AccountAudience.Public, cancellationToken);

    private bool UsesEmailLogin(AccountAudience audience, string? continuation)
    {
        var config = HttpContext.RequestServices.GetService<IConfiguration>();
        return AccountEmailLogin.UsesEmail(config, audience) ||
            (continuation is null && BrowserLogin.RequiresAccountEmail(Request, config));
    }

    private async Task<IActionResult> SignInAccountAsync(
        LoginViewModel model, AccountAudience audience, CancellationToken cancellationToken, EmailLoginContinuation? emailFlow = null)
    {
        ViewData["PublicLogin"] = audience == AccountAudience.Public;
        var useEmail = emailFlow is not null || UsesEmailLogin(audience, model.Continuation);
        var publicClient = emailFlow is { Scoped: true } ? emailFlow.ClientId : null;
        var entry = AccountEntryFlow.Current(HttpContext);
        if (entry is not null) model.ReturnUrl = "/login";
        var submittedAsEmail = entry is not null ? useEmail : Request.Path.Value?.EndsWith("/email", StringComparison.OrdinalIgnoreCase) == true;
        if (submittedAsEmail != useEmail)
            return BadRequest();

        ViewData["EmailLogin"] = useEmail;
        if (!ModelState.IsValid)
        {
            return View(nameof(Login), model);
        }

        var invalidCredentials = useEmail ? "邮箱或密码错误。" : "用户名或密码错误。";
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = Request.Headers.UserAgent.ToString();
        var identifier = model.UserName.Trim();

        using var ipLease = audience == AccountAudience.Public
            ? loginRateLimiter.AttemptPublicLoginByIp(ipAddress)
            : loginRateLimiter.AttemptByIp(ipAddress);
        if (!ipLease.IsAcquired)
        {
            return ViewWithError("尝试过于频繁，请稍后再试。", StatusCodes.Status429TooManyRequests);
        }

        using var accountLease = audience == AccountAudience.Public
            ? loginRateLimiter.AttemptPublicLoginByAccount(identifier)
            : loginRateLimiter.AttemptByAccount(identifier);
        if (!accountLease.IsAcquired)
        {
            return ViewWithError("尝试过于频繁，请稍后再试。", StatusCodes.Status429TooManyRequests);
        }

        var user = useEmail
            ? await userManager.FindByVerifiedEmailAsync(identifier, cancellationToken)
            : await userManager.FindByNameAsync(identifier);
        if (user is not null && !signInManager.Allows(user, audience)) user = null;
        var succeeded = false;
        PandaUser? signedInUser = null;
        string? failureReason = "user_not_found";

        if (user is not null && user.Status != UserStatus.Active)
        {
            failureReason = "account_frozen";
            // 用户可见文案与「用户名或密码错误」完全一致：区分文案（冻结/锁定/口令）等于免费向
            // 撞库者确认账号存在。真实原因只落 login_logs（运维可辨），响应耗时仍与「用户不存在」
            // 一样支付一次等价哈希代价，避免各分支形成可枚举的耗时指纹。
            await passwordHasher.VerifyAsync(dummyPasswordHash.Value, model.Password, cancellationToken);
            await loginAudit.RecordAsync(BuildLog(), cancellationToken);
            return ViewWithError(invalidCredentials);
        }

        if (user is not null)
        {
            var result = await signInManager.CheckPasswordSignInAsync(user, model.Password, lockoutOnFailure: true);
            succeeded = result.Succeeded;
            signedInUser = result.User;
            if (result.RequiresMfaReconfiguration && result.User is not null)
            {
                // TwoFactorEnabled 只是「曾开启 MFA」的遗留标志；MfaService.MfaStatus 的口径是
                // 「标志开启且无活跃因子」才需重配置——两处真值源在此对齐：标志遗留但仍有活跃
                // 因子时清标志自愈，按正常（挑战/直登）路径继续；无因子才进重配置流。
                if (mfa is null || !await mfa.HasVerifiableFactorAsync(result.User.Id, cancellationToken))
                {
                    if (entry is not null) return StatusCode(StatusCodes.Status403Forbidden);
                    await signInManager.SignInForMfaReconfigurationAsync(HttpContext, result.User, audience);
                    return LocalRedirect("/account/mfa/user/reconfigure");
                }

                result.User.TwoFactorEnabled = false;
                await userManager.UpdateAsync(result.User);
                // 该 outcome 的 Succeeded 为 false，但此路径密码已验证通过：改按成功继续，
                // 否则会被记成 not_allowed 并落回「用户名或密码错误」的死胡同。
                succeeded = true;
                signedInUser = result.User;
            }
            failureReason = succeeded ? null
                : result.IsLockedOut ? "locked_out"
                : result.IsNotAllowed ? "not_allowed"
                : "wrong_password";
        }
        else
        {
            // 时间侧信道拉平：用户不存在时同样付出一次 Argon2 代价（对固定 dummy 哈希校验一次），
            // 使两条路径耗时接近。否则「不存在的用户名」明显更快返回，响应内容再一致也可枚举账号。
            await passwordHasher.VerifyAsync(dummyPasswordHash.Value, model.Password, cancellationToken);
        }

        await loginAudit.RecordAsync(BuildLog(), cancellationToken);

        if (!succeeded)
        {
            // 同冻结分支：锁定与口令错误的用户可见文案不区分，真实原因只落 login_logs。
            return ViewWithError(invalidCredentials);
        }

        await using var decision = tenantTotp is null ? null
            : await tenantTotp.BeginLoginDecisionAsync(cancellationToken);
        var verifiedUser = signedInUser ?? throw new InvalidOperationException("Verified account is missing.");
        var isAdminLogin = (await userManager.GetRolesAsync(verifiedUser))
            .Contains(PandaUser.AdminRole, StringComparer.OrdinalIgnoreCase);
        var (mode, revision) = tenantTotp is null || isAdminLogin ? (TenantTotpMode.Legacy, 0L)
            : await tenantTotp.StateForAsync(verifiedUser.Id, cancellationToken);
        var needsChallenge = isAdminLogin || mode == TenantTotpMode.Required
            || (mode == TenantTotpMode.Legacy && authOptions.Value.LoginMfa.Enabled);
        if (mode == TenantTotpMode.Required && (mfa is null || loginMfaChallenges is null))
            return StatusCode(StatusCodes.Status503ServiceUnavailable);

        var hasFactor = needsChallenge && mfa is not null
            && await mfa.HasVerifiableFactorAsync(verifiedUser.Id, cancellationToken);
        if (mode == TenantTotpMode.Required && !hasFactor)
        {
            if (entry is not null) return StatusCode(StatusCodes.Status403Forbidden);
            loginMfaChallenges!.IssueEnrollment(HttpContext, verifiedUser.Id, verifiedUser.SecurityStamp!,
                SafeReturnUrl(model.ReturnUrl), revision, audience, verifiedUser.PlatformAccessVersion, useEmail, publicClient);
            if (decision is not null) await decision.CommitAsync(cancellationToken);
            return LocalRedirect("/account/mfa/enroll");
        }

        if (hasFactor && loginMfaChallenges is not null)
        {
            loginMfaChallenges.Issue(HttpContext, verifiedUser.Id, verifiedUser.SecurityStamp ?? "", audience,
                verifiedUser.PlatformAccessVersion, SafeReturnUrl(model.ReturnUrl), useEmail, publicClient);
            await RecordSecurityEventAsync("login.mfa_challenge_required", verifiedUser.Id, cancellationToken);
            if (decision is not null) await decision.CommitAsync(cancellationToken);
            if (entry is not null) return LocalRedirect(entry.Path = "/verify");
            return Redirect($"/account/mfa/challenge?returnUrl={Uri.EscapeDataString(SafeReturnUrl(model.ReturnUrl))}");
        }

        await signInManager.CompleteLoginAsync(HttpContext, verifiedUser, audience, useEmail, publicClient: publicClient);
        if (decision is not null) await decision.CommitAsync(cancellationToken);
        return BrowserLogin.Complete(this, model.ReturnUrl);

        string SafeReturnUrl(string? returnUrl)
            => Url.IsLocalUrl(returnUrl) ? returnUrl! : "/me/";

        IActionResult ViewWithError(string message, int? statusCode = null)
        {
            ModelState.AddModelError(string.Empty, new AccountPageText(Request).T(message));
            if (statusCode == StatusCodes.Status429TooManyRequests) Response.Headers["Retry-After"] = "60";
            var result = View(nameof(Login), model);
            result.StatusCode = statusCode;
            return result;
        }

        LoginLog BuildLog() => new()
        {
            UserId = user?.Id,
            UserName = identifier,
            ClientId = emailFlow?.ClientId,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            Succeeded = succeeded,
            FailureReason = failureReason,
        };
    }

    private Task RecordSecurityEventAsync(string eventType, string userId, CancellationToken cancellationToken)
        => securityEvents is null
            ? Task.CompletedTask
            : securityEvents.RecordAsync(new SecurityEventEntry(
                eventType,
                userId,
                userId,
                "user",
                userId,
                null,
                null,
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(),
                HttpContext.TraceIdentifier), cancellationToken);

    [HttpPost("logout")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        // 登出兜底清理 MFA 会话残留：pending 挑战 cookie（5 分钟 TTL 内可凭验证码重入完成登录）
        // 与遗留重配置 cookie 若不清除，登出后的共享设备仍能继续第二因子/重配置流程。
        loginMfaChallenges?.Clear(HttpContext);
        if (await HttpContext.AuthenticateAsync(LoginSessionService.ReconfigurationScheme) is { Succeeded: true })
        {
            await signInManager.SignOutReconfigurationAsync(HttpContext);
        }
        // 登出后回登录页而非 /me/：me 未认证会被立刻 challenge 回登录页，多一跳无意义；
        // auth 源根路径（/）在公网形态由网关指回 /account/login，直接落登录表单路径最短。
        // Notice 经 TempData 一次性提示「已安全退出」，登录 GET 已渲染（见 Login 视图）。
        TempData["Notice"] = "已安全退出。";
        await signInManager.SignOutAsync(HttpContext);
        return Redirect("/account/login");
    }
}
