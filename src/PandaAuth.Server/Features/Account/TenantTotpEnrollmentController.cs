using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Account;

[AllowAnonymous]
[Route("~/account/mfa/enroll")]
[ResponseCache(Location = ResponseCacheLocation.None, NoStore = true)]
public sealed class TenantTotpEnrollmentController(
    PandaAuthDbContext db,
    UserService users,
    TenantTotpPolicyService policy,
    TotpFactorService factors,
    MfaService mfa,
    LoginMfaChallengeService challenges,
    LoginSessionService sessions,
    AccountVerificationService verification,
    LoginRateLimiter rateLimiter,
    SecurityEventWriter audit) : Controller
{
    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
        => await ResolveAsync(cancellationToken) is { } pending
            ? EnrollmentView(pending.User)
            : LocalRedirect("/account/login");

    [HttpPost("email/send")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SendEmail(CancellationToken cancellationToken)
    {
        if (await ResolveAsync(cancellationToken) is not { } pending)
            return LocalRedirect("/account/login");
        var result = await verification.BeginEmailConfirmationAsync(pending.User.Id, cancellationToken);
        return EnrollmentView(pending.User, message: result.Succeeded
            ? "请查收验证邮件。"
            : "无法验证当前邮箱，请联系管理员。");
    }

    [HttpPost("email/confirm")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ConfirmEmail(string? code, CancellationToken cancellationToken)
    {
        if (await ResolveAsync(cancellationToken) is not { } pending)
            return LocalRedirect("/account/login");
        if (!string.IsNullOrWhiteSpace(code)
            && (await verification.ConsumeEmailConfirmationAsync(pending.User.Id, code, cancellationToken)).Succeeded)
            return LocalRedirect("/account/mfa/enroll");
        return EnrollmentView(pending.User, message: "邮箱验证令牌无效或已过期。");
    }

    [HttpPost("begin")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Begin(CancellationToken cancellationToken)
    {
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        if (await ResolveAsync(cancellationToken, lockForWrite: true) is not { } pending)
            return LocalRedirect("/account/login");
        if (!pending.User.EmailConfirmed)
            return EnrollmentView(pending.User);

        using var ip = rateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var user = rateLimiter.AttemptMfaChallengeByUser(pending.User.Id);
        if (!ip.IsAcquired || !user.IsAcquired)
            return StatusCode(StatusCodes.Status429TooManyRequests);

        var enrollment = await factors.BeginEnrollmentAsync(pending.User.Id, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return EnrollmentView(pending.User, enrollment);
    }

    [HttpPost("confirm")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Confirm(Guid factorId, string? code, CancellationToken cancellationToken)
    {
        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        if (await ResolveAsync(cancellationToken, lockForWrite: true) is not { } pending)
            return LocalRedirect("/account/login");
        if (!pending.User.EmailConfirmed)
            return EnrollmentView(pending.User);

        using var ip = rateLimiter.AttemptMfaChallengeByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var user = rateLimiter.AttemptMfaChallengeByUser(pending.User.Id);
        if (!ip.IsAcquired || !user.IsAcquired)
            return StatusCode(StatusCodes.Status429TooManyRequests);
        if (string.IsNullOrWhiteSpace(code) || !await factors.ConfirmAsync(pending.User.Id, factorId, code.Trim(), cancellationToken))
            return EnrollmentView(pending.User, message: "验证码无效或已过期，请重新开始绑定。");

        await audit.RecordAsync(new SecurityEventEntry("user.totp_confirmed", pending.User.Id,
            pending.User.Id, "user", pending.User.Id, MfaClaimTypes.Totp, null, null, null, HttpContext.TraceIdentifier),
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        await sessions.CompleteLoginAsync(HttpContext, pending.User, pending.Audience, pending.EmailLogin,
            MfaClaimTypes.Totp, publicClient: pending.PublicClient);
        challenges.Clear(HttpContext);
        return BrowserLogin.Complete(this, pending.ReturnUrl);
    }

    private async Task<(PandaUser User, string ReturnUrl, AccountAudience Audience, bool EmailLogin, string? PublicClient)?>
        ResolveAsync(CancellationToken cancellationToken, bool lockForWrite = false)
    {
        if (challenges.Read(HttpContext) is not { EnrollmentReturnUrl: { } returnUrl } pending
            || !Url.IsLocalUrl(returnUrl))
            return null;

        if (lockForWrite)
            await AccountSecurityTransaction.LockUserAsync(db, pending.UserId, cancellationToken);
        var user = await users.FindByIdAsync(pending.UserId);
        if (user is not { Status: UserStatus.Active } || user.SecurityStamp != pending.SecurityStamp
            || !pending.Allows(user, sessions)
            || await policy.StateForAsync(user.Id, cancellationToken) != (TenantTotpMode.Required, pending.EnrollmentRevision)
            || await mfa.HasVerifiableFactorAsync(user.Id, cancellationToken))
            return null;

        return (user, returnUrl, pending.Audience ?? user.Audience, pending.EmailLogin, pending.PublicClient);
    }

    private IActionResult EnrollmentView(PandaUser user, TotpEnrollment? enrollment = null, string? message = null)
        => View("Index", new TenantTotpEnrollmentViewModel(user.EmailConfirmed, enrollment, message));
}

public sealed record TenantTotpEnrollmentViewModel(bool EmailConfirmed, TotpEnrollment? Enrollment, string? Message);
