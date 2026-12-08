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
    IWebHostEnvironment environment,
    IConfiguration configuration,
    UserService users,
    LoginRateLimiter limiter,
    AccountVerificationService verification) : Controller
{
    internal const string ConfigurationKey = "Auth:PublicRegistrationPilot";
    private bool Enabled => environment.IsDevelopment() && configuration.GetValue<bool>(ConfigurationKey);

    [HttpGet]
    public IActionResult Register(string? returnUrl) => Enabled
        ? View(new RegistrationForm { ReturnUrl = LocalReturn(returnUrl) })
        : NotFound();

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(RegistrationForm form, CancellationToken cancellationToken)
    {
        if (!Enabled) return NotFound();
        if (!ModelState.IsValid || !TestEmail(form.Email)) return Invalid("Register", form);
        var email = form.Email.Trim();
        using var ip = limiter.AttemptByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var account = limiter.AttemptByAccount(email);
        if (ip.IsAcquired && account.IsAcquired)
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
                await verification.BeginEmailConfirmationAsync(user.Id, cancellationToken);
        }

        return View("Confirm", new RegistrationConfirmation { Email = email, ReturnUrl = LocalReturn(form.ReturnUrl) });
    }

    [HttpGet("confirm")]
    public IActionResult Confirm(string? returnUrl) => Enabled
        ? View(new RegistrationConfirmation { ReturnUrl = LocalReturn(returnUrl) })
        : NotFound();

    [HttpPost("confirm")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Confirm(RegistrationConfirmation form, CancellationToken cancellationToken)
    {
        if (!Enabled) return NotFound();
        IActionResult Denied() => Invalid("Confirm",
            new RegistrationConfirmation { Email = form.Email, ReturnUrl = LocalReturn(form.ReturnUrl) });
        if (!ModelState.IsValid || !TestEmail(form.Email)) return Denied();
        using var ip = limiter.AttemptByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        using var account = limiter.AttemptByAccount(form.Email.Trim());
        if (!ip.IsAcquired || !account.IsAcquired) return Denied();

        var user = await users.FindByEmailAsync(form.Email.Trim());
        if (user is null) return Denied();
        var result = await verification.CompletePublicRegistrationAsync(
            user.Id, form.Token, form.Password, cancellationToken);
        if (!result.Succeeded) return Denied();
        return RedirectToAction("Login", "Account", new { returnUrl = LocalReturn(form.ReturnUrl) });
    }

    private IActionResult Invalid(string view, object form)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, "无法完成操作。请核对测试邮箱、验证码和密码后重试。");
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return View(view, form);
    }

    private string? LocalReturn(string? value) => Url.IsLocalUrl(value) ? value : null;
    private static bool TestEmail(string value) => value.Trim().EndsWith(".test", StringComparison.OrdinalIgnoreCase);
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
