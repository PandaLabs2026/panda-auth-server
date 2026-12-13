using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed class ApplicationGrantTests
{
    [Fact]
    public async Task RevocationAndRegrantInvalidateOldVersionWithoutChangingOtherApplication()
    {
        using var host = TestUserStoreHost.Create();
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "user@example.test", EmailConfirmed = true, Audience = AccountAudience.Public };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var grants = new ApplicationGrantStore(db, TimeProvider.System);
        const string key = ApplicationGrant.AccountAdmin;
        const string other = ApplicationGrant.IdentityAdmin;
        Task<ApplicationGrantState?> Change(bool enabled, long version) =>
            grants.ChangeAsync(user.Id, key, enabled, version, "operator", default);

        Assert.Equal(new ApplicationGrantState(false, 0), await grants.ReadAsync(user.Id, key, default));
        Assert.Equal(new ApplicationGrantState(true, 1), await Change(true, 0));
        Assert.Equal(new ApplicationGrantState(true, 1), await Change(true, 0));
        Assert.Null(await Change(false, 0));
        Assert.Equal(new ApplicationGrantState(true, 1),
            await grants.ChangeAsync(user.Id, other, true, 0, "operator", default));
        Assert.Equal(new ApplicationGrantState(false, 2), await Change(false, 1));
        Assert.Equal(new ApplicationGrantState(false, 2), await Change(false, 1));
        Assert.Null(await Change(true, 0));
        var grant = await db.ApplicationGrants.SingleAsync(g => g.ApplicationKey == key);
        Assert.False(grant.Accepts(1));
        Assert.False(grant.Accepts(2));
        Assert.Equal("operator", grant.RevokedBy);
        Assert.Equal(new ApplicationGrantState(true, 3), await Change(true, 2));
        Assert.False(grant.Accepts(1));
        Assert.True(grant.Accepts(3));
        Assert.Null(grant.RevokedBy);
        Assert.Equal(new ApplicationGrantState(true, 1), await grants.ReadAsync(user.Id, other, default));
        Assert.Equal(4, await db.SecurityEvents.CountAsync());
        Assert.Equal(AccountAudience.Public, user.Audience);
    }

    [Fact]
    public async Task UnknownApplicationSelfGrantAndPendingAccountsCannotReceiveAccess()
    {
        using var host = TestUserStoreHost.Create();
        var db = host.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { EmailActivationPending = true };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var grants = new ApplicationGrantStore(db, TimeProvider.System);
        const string key = ApplicationGrant.IdentityAdmin;
        await Assert.ThrowsAsync<ArgumentException>(() => grants.ChangeAsync(user.Id, key, true, 0, user.Id, default));
        await Assert.ThrowsAsync<ArgumentException>(() => grants.ChangeAsync(user.Id, "unknown", true, 0, "operator", default));
        Assert.Null(await grants.ChangeAsync(user.Id, key, true, 0, "operator", default));
        Assert.Empty(db.ApplicationGrants);
        Assert.Empty(db.SecurityEvents);
    }
}
