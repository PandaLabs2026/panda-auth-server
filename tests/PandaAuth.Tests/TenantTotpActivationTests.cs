using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantTotpActivationTests
{
    [PostgresFact]
    public async Task Activation_revokes_ordinary_credentials_and_tokens_but_preserves_admin_and_other_database()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var other = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await using var otherScope = other.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var otherDb = otherScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync("20261122091003_DropLegacyUserColumns");
        await using (var historical = HistoricalAccountSchema.Open(db))
            await SeedAsync(historical);
        await SeedAsync(otherDb);
        await db.Database.MigrateAsync();
        Assert.Equal(TenantTotpMode.Legacy, (await db.TenantTotpPolicies.SingleAsync()).Mode);
        Assert.Equal(2, await db.TotpFactors.CountAsync(x => x.RevokedAt == null));

        var unbound = Create(db, null);
        Assert.Null(await unbound.ActivateAsync(default));
        var service = Create(db, "t0042");
        var activated = await service.ActivateAsync(default);
        Assert.NotNull(activated);
        Assert.Equal(TenantTotpMode.Disabled, activated.Mode);
        Assert.Equal(1, activated.Revision);
        Assert.Equal(1, await db.TotpFactors.CountAsync(x => x.RevokedAt == null && x.UserId == "admin"));
        Assert.Empty(await db.TotpFactors.Where(x => x.RevokedAt == null && x.UserId == "member").ToListAsync());
        Assert.Equal(["admin"], await db.MfaRecoveryCodes.Select(x => x.UserId).ToArrayAsync());
        Assert.False((await db.Users.AsNoTracking().SingleAsync(x => x.Id == "member")).TwoFactorEnabled);
        Assert.Equal("revoked", (await db.Set<OpenIddictEntityFrameworkCoreToken>().AsNoTracking().SingleAsync(x => x.Subject == "member")).Status);
        Assert.Equal("valid", (await db.Set<OpenIddictEntityFrameworkCoreToken>().AsNoTracking().SingleAsync(x => x.Subject == "admin")).Status);
        Assert.Equal(2, await otherDb.TotpFactors.CountAsync(x => x.RevokedAt == null));

        Assert.Null(await service.SetRequiredAsync("member", 1, required: true, default));
        Assert.Equal(TenantTotpMode.Required, (await service.SetRequiredAsync("admin", 1, required: true, default))?.Mode);
        Assert.Null(await service.SetRequiredAsync("admin", 1, required: false, default));
        Assert.Equal(TenantTotpMode.Required, (await service.ActivateAsync(default))?.Mode);
        Assert.Equal(TenantTotpMode.Disabled, (await service.SetRequiredAsync("admin", 2, required: false, default))?.Mode);
        Assert.Equal(3, await db.SecurityEvents.CountAsync(x => x.EventType == "tenant.totp_policy_changed"));
        var downgrade = await Assert.ThrowsAsync<PostgresException>(
            () => db.GetService<IMigrator>().MigrateAsync("20261122091003_DropLegacyUserColumns"));
        Assert.Contains("active tenant TOTP policy", downgrade.MessageText);
        Assert.Equal(TenantTotpMode.Disabled, (await db.TenantTotpPolicies.AsNoTracking().SingleAsync()).Mode);
    }

    [PostgresFact]
    public async Task FailedAuditRollsBackPolicyAndCredentialChanges()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await SeedAsync(db);
        var options = Options.Create(new AuthOptions
        {
            Issuer = "https://t0042-auth.s001.pandacloud.cc/",
            TenantTotpDedicatedTenant = "t0042",
        });
        var service = new TenantTotpPolicyService(db, options, new SecurityEventWriter(db, new UnavailableClock()), TimeProvider.System);

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ActivateAsync(default));

        await using var readScope = fixture.Services.CreateAsyncScope();
        var persisted = readScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        Assert.Equal(TenantTotpMode.Legacy, (await persisted.TenantTotpPolicies.SingleAsync()).Mode);
        Assert.Equal(2, await persisted.TotpFactors.CountAsync(factor => factor.RevokedAt == null));
        Assert.Equal(2, await persisted.MfaRecoveryCodes.CountAsync());
        Assert.Equal(2, await persisted.Set<OpenIddictEntityFrameworkCoreToken>().CountAsync(token => token.Status == "valid"));
    }

    [PostgresFact]
    public async Task ActivationCannotPassAnInFlightAccountWrite()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var accountScope = fixture.Services.CreateAsyncScope();
        await using var changeScope = fixture.Services.CreateAsyncScope();
        var accountDb = accountScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var changeDb = changeScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await SeedAsync(accountDb);
        await changeDb.Database.OpenConnectionAsync();
        await changeDb.Database.ExecuteSqlRawAsync("SET lock_timeout = '300ms'");

        await using (var enrollment = await AccountSecurityTransaction.BeginAsync(accountDb))
        {
            await AccountSecurityTransaction.LockUserAsync(accountDb, "member", default);
            accountDb.TotpFactors.Add(new MfaTotpFactor { Id = Guid.NewGuid(), UserId = "member" });
            await accountDb.SaveChangesAsync();

            var blocked = await Assert.ThrowsAsync<PostgresException>(
                () => Create(changeDb, "t0042").ActivateAsync(default));
            Assert.Equal(PostgresErrorCodes.LockNotAvailable, blocked.SqlState);
            await enrollment.CommitAsync();
        }

        Assert.Equal(TenantTotpMode.Disabled, (await Create(changeDb, "t0042").ActivateAsync(default))?.Mode);
        Assert.Equal(2, await changeDb.TotpFactors.CountAsync(factor => factor.UserId == "member" && factor.RevokedAt != null));
    }

    private sealed class UnavailableClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => throw new InvalidOperationException("isolated audit failure");
    }

    private static TenantTotpPolicyService Create(PandaAuthDbContext db, string? tenant)
        => new(db, Options.Create(new AuthOptions
        {
            Issuer = "https://t0042-auth.s001.pandacloud.cc/",
            TenantTotpDedicatedTenant = tenant,
        }), new SecurityEventWriter(db, TimeProvider.System), TimeProvider.System);

    private static async Task SeedAsync(PandaAuthDbContext db)
    {
        db.Users.AddRange(new PandaUser { Id = "member", TwoFactorEnabled = true }, new PandaUser { Id = "admin" });
        db.Roles.Add(new PandaRole { Id = "role-admin", Name = "admin", NormalizedName = "ADMIN" });
        db.UserRoles.Add(new PandaUserRole { UserId = "admin", RoleId = "role-admin" });
        foreach (var userId in new[] { "member", "admin" })
        {
            db.TotpFactors.Add(new MfaTotpFactor { Id = Guid.NewGuid(), UserId = userId, ConfirmedAt = DateTimeOffset.UtcNow });
            db.MfaRecoveryCodes.Add(new MfaRecoveryCode { UserId = userId });
            db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new OpenIddictEntityFrameworkCoreToken
            {
                Id = userId,
                Subject = userId,
                Type = "refresh_token",
                Status = "valid",
            });
        }
        await db.SaveChangesAsync();
    }
}
