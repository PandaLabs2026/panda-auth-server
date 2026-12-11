using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Caching.Memory;

namespace PandaAuth.IdentityWorkspace;

internal sealed class IdentityTickets(IMemoryCache cache) : ITicketStore
{
    private readonly object gate = new();
    private static readonly TimeSpan TicketLifetime = TimeSpan.FromMinutes(15);

    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var handle = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        if (ticket.Properties.GetString(AccountShell.SessionProperty) is not { } instance)
            return Task.FromResult(handle);
        lock (gate)
        {
            if (cache.TryGetValue(("revoked", instance), out _)) return Task.FromResult(handle);
            if (cache.Get<string>(("shell", instance)) is { } previous)
                cache.Remove(previous);
            var expires = ticket.Properties.ExpiresUtc ?? DateTimeOffset.UtcNow.Add(TicketLifetime);
            cache.Set(handle, TicketSerializer.Default.Serialize(ticket), expires);
            cache.Set(("shell", instance), handle, expires);
        }
        return Task.FromResult(handle);
    }

    public Task<AuthenticationTicket?> RetrieveAsync(string key) =>
        Task.FromResult(cache.TryGetValue<byte[]>(key, out var bytes) && bytes is not null
            ? TicketSerializer.Default.Deserialize(bytes)
            : null);

    public Task RemoveAsync(string key)
    {
        cache.Remove(key);
        return Task.CompletedTask;
    }

    internal void RevokeShell(string instance)
    {
        lock (gate)
        {
            cache.Set(("revoked", instance), true, TicketLifetime);
            if (cache.Get<string>(("shell", instance)) is { } handle) cache.Remove(handle);
            cache.Remove(("shell", instance));
            cache.Remove(HostedIdentityActions.PendingKey(instance));
        }
    }

    // This first read-only slice uses fixed-lifetime tickets without renewal.
    public Task RenewAsync(string key, AuthenticationTicket ticket) => Task.CompletedTask;
}
