using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantApplicationAdminGrantPostgresTests
{
    private static readonly Guid Qualification = Guid.Parse("673c8efd-dd68-49c5-8801-50668729b45f");

    [PostgresFact]
    public async Task Replay_of_a_grant_after_revocation_cannot_restore_access_or_duplicate_audit()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var (actor, target) = await SeedAsync(db);
        var service = new TenantApplicationAdminGrantService(db, TimeProvider.System);
        var grant = new TenantApplicationAdminChange(true, 0, Guid.NewGuid());

        var granted = await ChangeAsync(service, target, actor.Id, grant);
        Assert.Equal(new TenantApplicationAdminState(true, 1), granted.State);
        var revoked = await ChangeAsync(service, target, actor.Id, new(false, 1, Guid.NewGuid()));
        Assert.Equal(new TenantApplicationAdminState(false, 2), revoked.State);

        var repeated = await service.ChangeAsync(target, actor.Id, grant,
            _ => throw new InvalidOperationException("Replays must not require a fresh proof."),
            _ => throw new InvalidOperationException("Replays must not query Oasis."), default, writesEnabled: true);
        Assert.Equal(granted, repeated);
        Assert.Equal(new TenantApplicationAdminState(false, 2), await service.ReadAsync(target, default));
        Assert.Equal(2, await db.TenantApplicationAdminOperations.CountAsync());
    }

    [PostgresFact]
    public async Task Concurrent_first_writes_leave_one_grant_and_one_conflict()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var firstScope = fixture.Services.CreateAsyncScope();
        await using var secondScope = fixture.Services.CreateAsyncScope();
        var firstDb = firstScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var (actor, target) = await SeedAsync(firstDb);
        var first = new TenantApplicationAdminGrantService(firstDb, TimeProvider.System);
        var second = new TenantApplicationAdminGrantService(secondScope.ServiceProvider
            .GetRequiredService<PandaAuthDbContext>(), TimeProvider.System);

        var results = await Task.WhenAll(
            ChangeAsync(first, target, actor.Id, new(true, 0, Guid.NewGuid())),
            ChangeAsync(second, target, actor.Id, new(true, 0, Guid.NewGuid())));

        Assert.Single(results, result => result.Status == TenantApplicationAdminChangeStatus.Applied);
        Assert.Single(results, result => result.Status == TenantApplicationAdminChangeStatus.Conflict);
        Assert.Equal(1, await firstDb.TenantApplicationAdminOperations.CountAsync());
    }

    [PostgresFact]
    public async Task A_demoted_operator_cannot_revoke_even_when_the_proof_would_pass()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var (actor, target) = await SeedAsync(db);
        var service = new TenantApplicationAdminGrantService(db, TimeProvider.System);
        Assert.Equal(TenantApplicationAdminChangeStatus.Applied,
            (await ChangeAsync(service, target, actor.Id, new(true, 0, Guid.NewGuid()))).Status);
        await db.UserRoles.Where(role => role.UserId == actor.Id).ExecuteDeleteAsync();

        var denied = await service.ChangeAsync(target, actor.Id, new(false, 1, Guid.NewGuid()),
            _ => throw new InvalidOperationException("Authorization precedes proof."),
            _ => throw new InvalidOperationException("Revocation must not query Oasis."), default, writesEnabled: true);
        Assert.Equal(TenantApplicationAdminChangeStatus.Forbidden, denied.Status);
        Assert.Equal(new TenantApplicationAdminState(true, 1), await service.ReadAsync(target, default));
    }

    private static Task<TenantApplicationAdminChangeResult> ChangeAsync(
        TenantApplicationAdminGrantService service, TenantApplicationAdminTarget target, string actor,
        TenantApplicationAdminChange request)
        => service.ChangeAsync(target, actor, request, _ => Task.FromResult(true),
            _ => request.Active == true ? Task.FromResult<Guid?>(Qualification)
                : throw new InvalidOperationException("Revocation must not query Oasis."), default, writesEnabled: true);

    private static async Task<(PandaUser Actor, TenantApplicationAdminTarget Target)> SeedAsync(PandaAuthDbContext db)
    {
        var actor = new PandaUser();
        var account = new PandaUser();
        var role = await db.Roles.SingleOrDefaultAsync(row => row.NormalizedName == "ADMIN");
        if (role is null)
        {
            role = new PandaRole { Name = "admin", NormalizedName = "ADMIN" };
            db.Roles.Add(role);
        }
        db.Users.AddRange(actor, account);
        db.UserRoles.Add(new PandaUserRole { RoleId = role.Id, UserId = actor.Id });
        await db.SaveChangesAsync();
        return (actor, new(TenantId.Parse("t0000"), "t0000-oasis", account.Id));
    }
}
