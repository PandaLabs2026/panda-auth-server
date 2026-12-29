using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

// Only called for completed interactive verification. No authentication handler
// reads these markers. The encrypted value contains only the fixed issue time.
internal sealed class NewEnvironmentLogin(PandaAuthDbContext db, NewEnvironmentNotices notices,
    NewEnvironmentRecipients approved, IDataProtectionProvider keys, TimeProvider clock)
{
    internal const string Prefix = "__Host-PandaLoginEnvironment-";
    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);
    private readonly Guid eventId = Guid.NewGuid();

    internal async Task CompleteAsync(HttpContext context, PandaUser user, bool registration, Func<Task> signIn)
    {
        var request = context.Request;
        if (!request.IsHttps || (!BrowserLogin.IsAccount(request) && !request.Host.Equals(new HostString("auth.pandacloud.cc"))) ||
            user.Audience != AccountAudience.Public || !user.EmailConfirmed || user.EmailActivationPending ||
            user.Status != UserStatus.Active || !approved.Allows(user.Email))
        {
            await signIn();
            return;
        }

        var now = clock.GetUtcNow();
        var protector = keys.CreateProtector("PandaAuth.LoginEnvironment.v1", request.Host.Host.ToLowerInvariant(), user.Id);
        foreach (var (name, value) in request.Cookies)
        {
            if (name.Length != Prefix.Length + 32 || !name.StartsWith(Prefix, StringComparison.Ordinal) ||
                value.Length is 0 or > 256) continue;
            try
            {
                var issued = protector.CreateProtector(name).Unprotect(value);
                if (!long.TryParse(issued, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ||
                    seconds > now.ToUnixTimeSeconds() || seconds <= (now - Lifetime).ToUnixTimeSeconds()) continue;
            }
            catch (CryptographicException) { continue; }
            await signIn();
            return;
        }

        // A separate random slot preserves the fixed lifetime for each account
        // without exposing a stable subject identifier in the cookie name.
        var slot = Prefix + Guid.NewGuid().ToString("N");
        var marker = protector.CreateProtector(slot).Protect(now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        var ct = context.RequestAborted;
        await using var transaction = registration ? null : await AccountSecurityTransaction.BeginAsync(db, ct);
        if (transaction is not null)
        {
            await notices.StageAsync(eventId, user.Id, ct);
            await db.SaveChangesAsync(ct);
        }
        await signIn();
        if (transaction is not null) await transaction.CommitAsync(ct);
        context.Response.OnStarting(() =>
        {
            if (context.Response.StatusCode is >= 200 and < 400)
                context.Response.Cookies.Append(slot, marker, new CookieOptions
                {
                    Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", MaxAge = Lifetime
                });
            return Task.CompletedTask;
        });
    }
}
