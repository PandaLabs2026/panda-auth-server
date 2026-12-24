using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class HostedOperationProofTests
{
    [PostgresFact]
    public async Task Recent_proof_is_one_use_and_bound_to_subject_session_and_exact_intent()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var directory = new SessionRevocationService(db, clock);
        var store = new MfaChallengeStore(db, clock);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Profile:HostedSecurityClientId"] = "fixture-client",
            [HostedOperationProof.EnabledKey] = "true",
        }).Build();
        var service = new HostedOperationProof(store, directory, db, config, clock);
        var user = new PandaUser { Audience = AccountAudience.Public, EmailConfirmed = true };
        var other = new PandaUser { Audience = AccountAudience.Public, EmailConfirmed = true };
        db.Users.AddRange(user, other);
        db.TotpFactors.AddRange(new[] { user, other }.Select(actor => new MfaTotpFactor
        {
            Id = Guid.NewGuid(), UserId = actor.Id, ConfirmedAt = clock.Now, CreatedAt = clock.Now,
            KeyVersion = "fixture", Nonce = new byte[12], Ciphertext = new byte[20], Tag = new byte[16],
        }));
        await db.SaveChangesAsync();
        var sid = await AddSession(user);
        var secondSid = await AddSession(user);
        var outsiderSid = await AddSession(other);
        var decision = new HostedOperationContext(new string('a', 43), new string('b', 64));

        async Task<Guid> Issue() => Assert.IsType<Guid>(await service.IssueAsync(user, sid, decision, default));
        var proof = await Issue();
        var input = new HostedOperationRedemption(decision, proof);
        Assert.Null(await service.RedeemAsync(other, outsiderSid, input, default));
        Assert.Equal(clock.GetUtcNow().ToUnixTimeSeconds(), await service.RedeemAsync(user, sid, input, default));
        Assert.Null(await service.RedeemAsync(user, sid, input, default));
        Assert.Null(await service.RedeemAsync(user, secondSid, input with { ProofId = await Issue() }, default));
        foreach (var changed in new[] { decision with { Intent = new string('c', 64) }, decision with { State = new string('b', 43) } })
        {
            var fresh = await Issue();
            Assert.Null(await service.RedeemAsync(user, sid, new(changed, fresh), default));
            Assert.Null(await service.RedeemAsync(user, sid, new(decision, fresh), default));
        }
        var expiring = await Issue();
        clock.Now = clock.Now.AddMinutes(5);
        Assert.Null(await service.RedeemAsync(user, sid, new(decision, expiring), default));
        var revoked = await Issue();
        await directory.RevokeAsync(PandaAuthSessionApi.SsoPartition, sid, default);
        Assert.Null(await service.RedeemAsync(user, sid, new(decision, revoked), default));
        var last = Assert.IsType<Guid>(await service.IssueAsync(user, secondSid, decision, default));
        await db.TotpFactors.Where(factor => factor.UserId == user.Id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(factor => factor.RevokedAt, clock.Now));
        Assert.Null(await service.RedeemAsync(user, secondSid, new(decision, last), default));

        async Task<string> AddSession(PandaUser actor)
        {
            var session = Guid.NewGuid().ToString("N");
            await directory.RecordAsync(new AccountBrowserSession
            {
                UserId = actor.Id,
                SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, session),
                SecurityVersion = AccountSecurityVersion.From(actor),
                ExpiresAt = clock.Now.AddHours(1),
            }, default);
            return session;
        }
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
