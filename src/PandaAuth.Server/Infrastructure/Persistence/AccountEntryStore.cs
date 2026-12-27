using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace PandaAuth.Server.Infrastructure.Persistence;

internal sealed class AccountEntryRecord
{
    public required string IdHash { get; init; }
    public required string Payload { get; set; }
    public Guid Version { get; set; }
    public bool Busy { get; set; }
    public DateTimeOffset ExpiresAt { get; init; }
}

// No bearer handle, authorization query, address, or login ticket is stored in clear.
// The short POST claim is durable before any mail, password or MFA side effect.
// A crashed writer leaves an inert row until expiry. Never retry the side effect.
internal sealed class AccountEntryStore(PandaAuthDbContext db, IDataProtectionProvider protection, TimeProvider clock)
{
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(20);
    internal static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private ITimeLimitedDataProtector Protector(string id, Guid version) =>
        protection.CreateProtector("PandaAuth.AccountEntry.v1", id, version.ToString("N")).ToTimeLimitedDataProtector();

    public async Task<string> StartAsync<T>(T state, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        await PruneAsync(db, now, 32, ct);
        var handle = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var id = Hash(handle);
        var version = Guid.NewGuid();
        var expiry = now.Add(Lifetime);
        var row = new AccountEntryRecord
        {
            IdHash = id, Version = version, ExpiresAt = expiry,
            Payload = Protector(id, version).Protect(JsonSerializer.Serialize(state), expiry)
        };
        db.AccountEntries.Add(row);
        try { await db.SaveChangesAsync(ct); }
        catch (Exception error) when (Uncertain(error))
        {
            db.Entry(row).State = EntityState.Detached;
            if (await ReadAsync(id, ct) is not { Busy: false } confirmed || confirmed.Version != version) throw;
        }
        return handle;
    }

    internal static Task<int> PruneAsync(PandaAuthDbContext context, DateTimeOffset now, int limit, CancellationToken ct) =>
        context.AccountEntries.Where(row => row.ExpiresAt <= now).OrderBy(row => row.ExpiresAt)
            .Take(limit).ExecuteDeleteAsync(ct);

    public Task<AccountEntryRecord?> ReadAsync(string id, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return db.AccountEntries.AsNoTracking().SingleOrDefaultAsync(r => r.IdHash == id && r.ExpiresAt > now, ct);
    }

    public T? Open<T>(AccountEntryRecord record) where T : class
    {
        try
        {
            return JsonSerializer.Deserialize<T>(Protector(record.IdHash, record.Version).Unprotect(record.Payload));
        }
        catch (Exception error) when (error is JsonException or CryptographicException)
        {
            return null;
        }
    }

    private IQueryable<AccountEntryRecord> Match(AccountEntryRecord row, bool busy)
    {
        var now = clock.GetUtcNow();
        return db.AccountEntries.Where(r => r.IdHash == row.IdHash && r.Version == row.Version &&
            r.Busy == busy && r.ExpiresAt > now);
    }

    private static bool Uncertain(Exception error) => error is DbException or DbUpdateException or TimeoutException;

    // Give the claim its own version. If the acknowledgement is lost a reader
    // can distinguish this writer from a racing POST, without repeating the write.
    public async Task<bool> ClaimAsync(AccountEntryRecord row, CancellationToken ct)
    {
        var claim = Guid.NewGuid();
        try
        {
            if (await Match(row, false).ExecuteUpdateAsync(p => p.SetProperty(r => r.Busy, true)
                    .SetProperty(r => r.Version, claim), ct) != 1) return false;
        }
        catch (Exception error) when (Uncertain(error))
        {
            if (await ReadAsync(row.IdHash, ct) is not { Busy: true } confirmed || confirmed.Version != claim) throw;
        }
        row.Version = claim;
        return true;
    }

    public async Task<bool> AdvanceAsync<T>(AccountEntryRecord row, T state, CancellationToken ct)
    {
        var next = Guid.NewGuid();
        var payload = Protector(row.IdHash, next).Protect(JsonSerializer.Serialize(state), row.ExpiresAt);
        try
        {
            if (await Match(row, true).ExecuteUpdateAsync(p => p.SetProperty(r => r.Version, next)
                    .SetProperty(r => r.Payload, payload).SetProperty(r => r.Busy, false), ct) != 1)
                return false;
        }
        catch (Exception error) when (Uncertain(error))
        {
            if (await ReadAsync(row.IdHash, ct) is not { Busy: false } confirmed || confirmed.Version != next) throw;
        }
        row.Version = next;
        return true;
    }

    public async Task<bool> ConsumeAsync(AccountEntryRecord row, CancellationToken ct) =>
        await Match(row, false).ExecuteDeleteAsync(ct) == 1;

    public async Task<bool> CancelAsync(IReadOnlyList<AccountEntryRecord> rows, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        foreach (var row in rows.OrderBy(r => r.IdHash, StringComparer.Ordinal))
            if (!await ConsumeAsync(row, ct)) return false;
        await transaction.CommitAsync(ct);
        return true;
    }
}
