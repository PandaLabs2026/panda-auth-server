using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Account;

[AllowAnonymous]
[Route("~/account/register")]
public sealed class PublicRegistrationController(
    PublicRegistrationPolicy policy,
    PublicRegistrationRateLimiter canaryLimiter,
    UserService users,
    LoginRateLimiter limiter,
    AccountVerificationService verification) : Controller
{

    [HttpGet]
    public IActionResult Register(string? returnUrl) => policy.Enabled
        ? View(new RegistrationForm { ReturnUrl = LocalReturn(returnUrl) })
        : NotFound();

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(RegistrationForm form, CancellationToken cancellationToken)
    {
        if (!policy.Enabled) return NotFound();
        if (!ModelState.IsValid) return Invalid("Register", form);
        var email = form.Email.Trim();
        using var ip = AttemptByIp();
        if (!ip.IsAcquired && policy.IsCanary)
        {
            canaryLimiter.IpLimited();
            return Throttled();
        }

        if (ip.IsAcquired && policy.Accepts(email) && MayProceed(email))
        {
            var user = await users.FindByEmailAsync(email);
            if (user is null)
            {
                var candidate = new PandaUser
                {
                    Email = email, UserName = email, RegisterChannel = RegisterChannel.Email, IsPublicSelfRegistered = true,
                };
                if ((await users.CreateAsync(candidate)).Succeeded) user = candidate;
            }

            if (user?.CanCompletePublicRegistration == true)
            {
                try
                {
                    await verification.BeginEmailConfirmationAsync(user.Id, cancellationToken);
                }
                catch (Exception error) when (policy.IsCanary && !cancellationToken.IsCancellationRequested &&
                    error is HttpRequestException or InvalidOperationException or OperationCanceledException)
                {
                    canaryLimiter.MailFailed();
                }
            }
        }
        else if (!policy.IsCanary && !policy.Accepts(email))
        {
            return Invalid("Register", form);
        }

        return View("Confirm", new RegistrationConfirmation { Email = email, ReturnUrl = LocalReturn(form.ReturnUrl) });
    }

    [HttpGet("confirm")]
    public IActionResult Confirm(string? returnUrl) => policy.Enabled
        ? View(new RegistrationConfirmation { ReturnUrl = LocalReturn(returnUrl) })
        : NotFound();

    [HttpPost("confirm")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Confirm(RegistrationConfirmation form, CancellationToken cancellationToken)
    {
        if (!policy.Enabled) return NotFound();
        IActionResult Denied() => Invalid("Confirm",
            new RegistrationConfirmation { Email = form.Email, ReturnUrl = LocalReturn(form.ReturnUrl) });
        if (!ModelState.IsValid) return Denied();
        var email = form.Email.Trim();
        using var ip = AttemptByIp();
        if (!ip.IsAcquired && policy.IsCanary)
        {
            canaryLimiter.IpLimited();
            return Throttled();
        }
        if (!ip.IsAcquired || !policy.Accepts(email) || !MayProceed(email)) return Denied();

        var user = await users.FindByEmailAsync(email);
        if (user is null) return Denied();
        var result = await verification.CompletePublicRegistrationAsync(
            user.Id, form.Token, form.Password, cancellationToken);
        if (!result.Succeeded) return Denied();
        return RedirectToAction("Login", "Account", new { returnUrl = LocalReturn(form.ReturnUrl) });
    }

    private IActionResult Invalid(string view, object form)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, "无法完成操作。请核对邮箱、验证码和密码后重试。");
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return View(view, form);
    }

    private System.Threading.RateLimiting.RateLimitLease AttemptByIp() => policy.IsCanary
        ? canaryLimiter.ByIp(HttpContext.Connection.RemoteIpAddress?.ToString())
        : limiter.AttemptByIp(HttpContext.Connection.RemoteIpAddress?.ToString());

    private bool MayProceed(string email)
    {
        using var account = policy.IsCanary ? canaryLimiter.ByAccount(email) : limiter.AttemptByAccount(email);
        if (!account.IsAcquired && policy.IsCanary) canaryLimiter.AccountLimited();
        return account.IsAcquired;
    }

    private IActionResult Throttled()
    {
        Response.Headers.RetryAfter = "60";
        return StatusCode(StatusCodes.Status429TooManyRequests);
    }

    private string? LocalReturn(string? value) => Url.IsLocalUrl(value) ? value : null;
}

public class RegistrationForm
{
    [Required, EmailAddress, StringLength(256)]
    public string Email { get; set; } = "";
    [StringLength(2048)]
    public string? ReturnUrl { get; set; }
}

public sealed class RegistrationConfirmation : RegistrationForm
{
    [Required, StringLength(128)]
    public string Token { get; set; } = "";
    [Required, StringLength(128, MinimumLength = 10)]
    public string Password { get; set; } = "";
}
