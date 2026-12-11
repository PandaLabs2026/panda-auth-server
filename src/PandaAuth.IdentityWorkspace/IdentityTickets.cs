using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Caching.Memory;

namespace PandaAuth.IdentityWorkspace;

internal sealed class IdentityTickets(IMemoryCache cache) : ITicketStore
{
    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var handle = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        cache.Set(handle, TicketSerializer.Default.Serialize(ticket),
            ticket.Properties.ExpiresUtc ?? DateTimeOffset.UtcNow.AddMinutes(15));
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

    // This first read-only slice uses fixed-lifetime tickets without renewal.
    public Task RenewAsync(string key, AuthenticationTicket ticket) => Task.CompletedTask;
}
