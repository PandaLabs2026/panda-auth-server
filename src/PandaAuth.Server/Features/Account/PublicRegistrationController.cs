using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

[Route("~/account/public/register")]
public sealed class PublicRegistrationController(IDataProtectionProvider protection, IConfiguration configuration) : Controller
{
    internal const string IntentPurpose = "PandaAuth.PublicRegistration.Intent.v2";
    internal const string ResultPurpose = "PandaAuth.PublicRegistration.Result.v2";
    internal const string ResultCookie = "PandaAuth.PublicRegistration.v1";
    internal const string EnabledConfiguration = "Auth:PublicRegistration:Enabled";

    [HttpGet("~/account/entry/register")]
    [AccountEntryStep]
    public Task<IActionResult> EntryRegister(CancellationToken ct) =>
        Index(AccountEntryFlow.Current(HttpContext)!.Registration, ct);

    [HttpPost("~/account/entry/register")]
    [ValidateAntiForgeryToken]
    [AccountEntryStep]
    public Task<IActionResult> EntryRegister([Bind("Email,Proof,Password")] PublicRegistrationForm posted, CancellationToken ct)
    {
        var entry = AccountEntryFlow.Current(HttpContext)!;
        ModelState.Remove(nameof(PublicRegistrationForm.Intent));
        var resend = Request.Form["EntryAction"] == "resend";
        var form = new PublicRegistrationForm
        {
            Intent = entry.Registration!, Challenge = entry.Challenge,
            Email = resend ? entry.Address : posted.Email, Proof = posted.Proof, Password = posted.Password
        };
        return form.Challenge.HasValue && !resend ? Complete(form, ct) : Send(form, ct);
    }

    [HttpGet]
    public async Task<IActionResult> Index(string? intent, CancellationToken ct)
    {
        NoStore();
        var transaction = await ResolveAsync(intent, ct);
        return transaction is null
            ? BadRequest()
            : Page(transaction, new PublicRegistrationForm { Intent = intent! });
    }

    [HttpPost("send")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Send(PublicRegistrationForm form, CancellationToken ct)
    {
        NoStore();
        var transaction = await ResolveAsync(form.Intent, ct);
        if (transaction is null)
            return BadRequest();

        var limiter = HttpContext.RequestServices.GetRequiredService<LoginRateLimiter>();
        using var lease = limiter.AttemptPublicRegistrationByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        if (!lease.IsAcquired)
            return StatusCode(StatusCodes.Status429TooManyRequests);
        if (!ModelState.IsValid || string.IsNullOrWhiteSpace(form.Email))
            return Page(transaction, new PublicRegistrationForm { Intent = form.Intent });

        var registration = HttpContext.RequestServices.GetRequiredService<PublicRegistrationService>();
        var challenge = await registration.BeginAsync(transaction.Id, form.Email, transaction.Scoped, ct);
        if (AccountEntryFlow.Current(HttpContext) is { } entry)
        {
            entry.Challenge = challenge;
            entry.Address = form.Email;
        }
        ModelState.Clear();
        return Page(transaction, new PublicRegistrationForm { Intent = form.Intent, Challenge = challenge });
    }

    [HttpPost("complete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Complete(PublicRegistrationForm form, CancellationToken ct)
    {
        NoStore();
        var transaction = await ResolveAsync(form.Intent, ct);
        if (transaction is null || form.Challenge is not { } challenge)
            return BadRequest();

        var limiter = HttpContext.RequestServices.GetRequiredService<LoginRateLimiter>();
        using var lease = limiter.AttemptPublicRegistrationByIp(HttpContext.Connection.RemoteIpAddress?.ToString());
        if (!lease.IsAcquired)
            return StatusCode(StatusCodes.Status429TooManyRequests);

        var registration = HttpContext.RequestServices.GetRequiredService<PublicRegistrationService>();
        if (!ModelState.IsValid || form.Proof is null || form.Password is null ||
            await registration.CompleteAsync(transaction.Id, challenge, form.Proof, form.Password, transaction.Scoped, ct) is not { } account)
        {
            ModelState.Clear();
            ModelState.AddModelError(string.Empty, new AccountPageText(Request).T("无法完成注册。请检查验证码和密码，或返回登录。"));
            return Page(transaction, new PublicRegistrationForm { Intent = form.Intent, Challenge = challenge });
        }

        await HttpContext.RequestServices.GetRequiredService<LoginSessionService>()
            .CompleteLoginAsync(HttpContext, account, account.Audience, emailLogin: true, registration: true,
                publicClient: transaction.Scoped ? transaction.ClientId : null);
        if (AccountEntryFlow.Current(HttpContext) is { } entry)
            return LocalRedirect(entry.ReturnUrl);

        var result = new PublicRegistrationResult(challenge, account.Id, transaction.ClientId, transaction.Nonce, transaction.StateHash);
        var token = protection.CreateProtector(ResultPurpose).ToTimeLimitedDataProtector()
            .Protect(JsonSerializer.Serialize(result), TimeSpan.FromMinutes(5));
        Response.Cookies.Append(ResultCookie, token, new CookieOptions
        {
            HttpOnly = true, Secure = Request.IsHttps, SameSite = SameSiteMode.Lax, MaxAge = TimeSpan.FromMinutes(5),
            Path = Request.PathBase.Add("/connect/authorize").Value,
        });
        return LocalRedirect(transaction.ReturnUrl);
    }

    private IActionResult Page(PublicRegistrationIntent transaction, PublicRegistrationForm form)
    {
        ViewData["LoginReturnUrl"] = transaction.ReturnUrl;
        ViewData["PublicIdentityName"] = transaction.Bamboo ? "Bamboo" : "Panda Labs";
        ViewData["Title"] = transaction.Bamboo ? "注册并开通工作区" : "注册账号";
        return View("PublicRegistration", form);
    }

    private async Task<PublicRegistrationIntent?> ResolveAsync(string? protectedIntent, CancellationToken ct)
    {
        if (!configuration.GetValue<bool>(EnabledConfiguration) || string.IsNullOrEmpty(protectedIntent))
            return null;

        try
        {
            var intent = JsonSerializer.Deserialize<PublicRegistrationIntent>(
                protection.CreateProtector(IntentPurpose).ToTimeLimitedDataProtector().Unprotect(protectedIntent));
            if (intent is null || !EnabledFor(configuration, intent.ClientId) ||
                intent.Scoped != PublicSso.Includes(configuration, intent.ClientId))
                return null;
            var admission = HttpContext.RequestServices.GetRequiredService<AccountAdmission>();
            return await admission.AllowsRegistrationAsync(intent.ClientId, ct) ? intent : null;
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException)
        {
            return null;
        }
    }

    internal static bool EnabledFor(IConfiguration configuration, string? clientId)
    {
        if (clientId is null || !configuration.GetValue<bool>(EnabledConfiguration))
            return false;
        var allowlist = configuration["Auth:PublicRegistration:ClientAllowlist"];
        return allowlist is null || allowlist.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Contains(clientId, StringComparer.Ordinal);
    }

    // The protected return path already carries the complete OIDC state.
    // Bind the receipt to a digest so the registration URL and cookie stay bounded.
    internal static string HashState(string state) =>
        Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(state)));

    private void NoStore()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
    }
}

public sealed class PublicRegistrationForm
{
    [Required]
    public string Intent { get; init; } = "";
    [EmailAddress, StringLength(254)]
    public string? Email { get; init; }
    public Guid? Challenge { get; init; }
    [StringLength(32)]
    public string? Proof { get; init; }
    [StringLength(128)]
    public string? Password { get; init; }
}

internal sealed record PublicRegistrationIntent(Guid Id, string ClientId, string Nonce, string StateHash, string ReturnUrl,
    bool Bamboo, bool Scoped = false);
internal sealed record PublicRegistrationResult(Guid Challenge, string Subject, string ClientId, string Nonce, string StateHash);
