using System.Threading.RateLimiting;
using Microsoft.Extensions.Caching.Memory;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

public sealed class PublicRegistrationRateLimiter(
    IMemoryCache cache, PublicRegistrationPolicy policy, ILogger<PublicRegistrationRateLimiter> logger) : IDisposable
{
    private readonly FixedWindowLimiterCache limits = new(cache);

    internal RateLimitLease ByIp(string? ip)
        => limits.Acquire("public-registration:ip:" + (ip ?? "unknown"), policy.IpPerMinute);

    internal RateLimitLease ByAccount(string email)
        => limits.Acquire("public-registration:account:" + UserService.Normalize(email), policy.AccountPerMinute);

    internal void IpLimited() => Signal(52201, "PublicRegistrationIpLimited", LogLevel.Warning);
    internal void AccountLimited() => Signal(52202, "PublicRegistrationAccountLimited", LogLevel.Warning);
    internal void MailFailed() => Signal(52203, "PublicRegistrationMailSubmitFailed", LogLevel.Error);

    private void Signal(int id, string name, LogLevel level)
    {
        using var permit = limits.Acquire("public-registration:signal:" + id, 1);
        if (permit.IsAcquired)
            logger.Log(level, new EventId(id, name), "Public registration signal {Signal}", name);
    }

    public void Dispose() => limits.Dispose();
}
