using System.Data.Common;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SingleAdminTransactionTests
{
    private sealed class Release(PandaAuthDbContext db, SingleAdminBatch? batch, bool withdraw,
        Func<Task>? afterSave = null) : ISingleAdminRelease
    {
        public bool ObservedWrites { get; private set; }
        public async Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct)
        {
            ObservedWrites = await db.ApplicationGrants.AsNoTracking().CountAsync(ct) == 2;
            if (ObservedWrites && afterSave is not null) await afterSave();
            return withdraw && ObservedWrites ? null : batch;
        }
    }

    // Trigger another connection at the actual database commit, after all business checks.
    private sealed class CommitProbe : DbTransactionInterceptor
    {
        public Func<Task>? BeforeCommit { get; set; }

        public override async ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction,
            TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
        {
            if (BeforeCommit is { } probe && eventData.Context!.ChangeTracker.Entries<ApplicationGrant>().Any())
            {
                BeforeCommit = null;
                await probe();
            }
            return result;
        }
    }

    public enum WriteAttempt
    {
        Matches,
        Missing,
        DifferentRequest,
        DifferentAction,
        OtherActor,
        OperatorDrift,
        ProofExpired,
        WithdrawnBeforeCommit,
        MissingLogin,
        AmbiguousLogin,
        LogoutDisabled,
        RevokedAfterSave,
        LogoutPending,
        CommitFirst
    }

    private sealed class TestClock(DateTimeOffset current) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => current;
        public void Advance(TimeSpan elapsed) => current += elapsed;
    }

    [PostgresTheory]
    [InlineData(WriteAttempt.Matches)]
    [InlineData(WriteAttempt.MissingLogin)]
    [InlineData(WriteAttempt.AmbiguousLogin)]
    [InlineData(WriteAttempt.LogoutDisabled)]
    [InlineData(WriteAttempt.RevokedAfterSave)]
    [InlineData(WriteAttempt.LogoutPending)]
    [InlineData(WriteAttempt.CommitFirst)]
    [InlineData(WriteAttempt.Missing)]
    [InlineData(WriteAttempt.OtherActor)]
    [InlineData(WriteAttempt.OperatorDrift)]
    [InlineData(WriteAttempt.DifferentRequest)]
    [InlineData(WriteAttempt.DifferentAction)]
    [InlineData(WriteAttempt.ProofExpired)]
    [InlineData(WriteAttempt.WithdrawnBeforeCommit)]
    public async Task PersistedProofRequiresFreshMatchingApprovalInAnIndependentWriteScope(WriteAttempt writeAttempt)
    {
        var probe = new CommitProbe();
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(probe);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var hash = new Argon2idPasswordHasher();
        const string password = "Strong!Pass123";
        var role = new PandaRole { Name = PandaAuthRoles.Admin, NormalizedName = "ADMIN" };
        db.Roles.Add(role);
        PandaUser Admin(string name)
        {
            var user = new PandaUser { UserName = name, NormalizedUserName = name.ToUpperInvariant(),
                Email = name + "@example.org", NormalizedEmail = name.ToUpperInvariant() + "@EXAMPLE.ORG",
                EmailConfirmed = true, Audience = AccountAudience.Platform };
            db.Users.Add(user);
            db.UserRoles.Add(new PandaUserRole { RoleId = role.Id, UserId = user.Id });
            return user;
        }
        var owner = Admin("owner");
        var seed = Admin("seed");
        owner.PasswordHash = await hash.HashAsync(password);
        var secret = RandomNumberGenerator.GetBytes(20);
        var protector = new TotpSecretProtector(TestGrants.TotpKey, "v1");
        var factorId = Guid.NewGuid();
        var encrypted = protector.Protect(owner.Id, factorId, secret);
        db.TotpFactors.Add(new MfaTotpFactor { Id = factorId, UserId = owner.Id, CreatedAt = clock.GetUtcNow(),
            ConfirmedAt = clock.GetUtcNow(), KeyVersion = encrypted.KeyVersion, Nonce = encrypted.Nonce,
            Ciphertext = encrypted.Ciphertext, Tag = encrypted.Tag });
        await db.SaveChangesAsync();
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        config["Auth:EmailLogin:AccountAdminEnabled"] = "true";
        config["IdentityWorkspace:GrantMigrationOnly"] = "true";
        config["IdentityWorkspace:SingleAdminMigration"] = "true";
        config["Auth:ApplicationGrants:Operators"] = owner.Id;
        config["Auth:ApplicationGrants:Migration:account-admin"] = owner.Id;
        config["Auth:ApplicationGrants:Migration:identity-admin"] = owner.Id;
        var now = clock.GetUtcNow().ToUnixTimeSeconds();
        config[PandaAuthSessionApi.SharedLogoutEnabled] = "true";
        var login = Guid.NewGuid().ToString("N");
        var actor = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim(PandaAuthClaims.SsoSessionId, login),
            new Claim("sub", owner.Id), new Claim("role", PandaAuthRoles.Admin),
            new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Human),
            new Claim(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(owner)),
            AccountAdmission.PlatformVersionClaim(owner),
            new Claim(MfaClaimTypes.Method, MfaClaimTypes.Totp),
            new Claim(MfaClaimTypes.VerifiedAt, now.ToString())], "TestBearer"))
            .SetAudiences(PandaAuthAdminApi.Audience).SetScopes(PandaAuthAdminApi.Scope)
            .SetPresenters(PandaAuthAdminApi.ClientId);

        var batch = await CreateBatchAsync(db, owner.Id, seed.Id, now);
        var requestId = JsonSerializer.Deserialize<JsonElement>(batch.Request).GetProperty("requestId").GetString();
        MfaOperationGrantService Proofs(PandaAuthDbContext context) => new(new MfaChallengeStore(context, clock),
            new TotpFactorService(context, protector, clock), context, new UserService(context, hash, clock), hash, clock);
        Guid operationId;
        Guid proofId;
        await using (var confirmationScope = fixture.Services.CreateAsyncScope())
        {
            var confirmationDb = confirmationScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var migration = new SingleAdminMigration(confirmationDb, config,
                new Release(confirmationDb, batch, false), Proofs(confirmationDb), clock);
            var digest = await migration.ReviewAsync(actor, default);
            Assert.Equal(batch.ApprovedSha256, digest);
            operationId = Guid.NewGuid();
            var action = new HostedAdminAction(operationId, MfaOperations.AdminMigrateOwnGrants, owner.Id,
                null, owner.Id, login, new string('A', 64), new string('b', 43),
                MigrationDigest: digest);
            var stale = await migration.ConfirmAsync(action with { MigrationDigest = new string('0', 64) },
                TestGrants.TotpCode(secret), password, default);
            Assert.Null(stale.Issued);
            var (proof, _) = await migration.ConfirmAsync(action, TestGrants.TotpCode(secret), password, default);
            Assert.NotNull(proof);
            proofId = proof.GrantId;
        }

        var laterApproval = writeAttempt switch
        {
            WriteAttempt.Missing => null,
            WriteAttempt.OperatorDrift => batch with
            {
                CurrentOperatorsJson = batch.CurrentOperatorsJson.Replace(owner.Id, seed.Id, StringComparison.Ordinal)
            },
            WriteAttempt.DifferentRequest => await CreateBatchAsync(db, owner.Id, seed.Id, now),
            _ => batch
        };
        if (writeAttempt == WriteAttempt.ProofExpired)
            clock.Advance(MfaOperationGrantService.GrantLifetime.Add(TimeSpan.FromSeconds(1)));

        await using var writerScope = fixture.Services.CreateAsyncScope();
        var writerDb = writerScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var revocations = new SessionRevocationService(db, clock);
        const string partition = PandaAuthSessionApi.SsoPartition;
        Task Logout() => revocations.RevokeAsync(partition, login, default);
        if (writeAttempt == WriteAttempt.LogoutDisabled) config[PandaAuthSessionApi.SharedLogoutEnabled] = "false";
        if (writeAttempt == WriteAttempt.MissingLogin)
            ((ClaimsIdentity)actor.Identity!).RemoveClaim(actor.FindFirst(PandaAuthClaims.SsoSessionId)!);
        if (writeAttempt == WriteAttempt.AmbiguousLogin)
            ((ClaimsIdentity)actor.Identity!).AddClaim(new Claim(PandaAuthClaims.SsoSessionId, Guid.NewGuid().ToString("N")));
        if (writeAttempt == WriteAttempt.CommitFirst)
            probe.BeforeCommit = async () =>
            {
                // A different device can sign out; only this session waits for commit.
                var other = Guid.NewGuid().ToString("N");
                await revocations.RevokeAsync(partition, other, default);
                Assert.True(await revocations.IsRevokedAsync(partition, other, default));
                await using var tx = await db.Database.BeginTransactionAsync();
                await db.Database.ExecuteSqlRawAsync("SET LOCAL lock_timeout = '250ms'");
                var error = await Assert.ThrowsAsync<PostgresException>(Logout);
                Assert.Equal(PostgresErrorCodes.LockNotAvailable, error.SqlState);
                await tx.RollbackAsync();
            };
        await using var pending = writeAttempt == WriteAttempt.LogoutPending ? await db.Database.BeginTransactionAsync() : null;
        if (pending is not null) await Logout();
        var release = new Release(writerDb, laterApproval, writeAttempt == WriteAttempt.WithdrawnBeforeCommit,
            writeAttempt == WriteAttempt.RevokedAfterSave ? Logout : null);
        var writer = new SingleAdminMigration(writerDb, config, release, Proofs(writerDb), clock);
        var granted = writeAttempt is WriteAttempt.Matches or WriteAttempt.CommitFirst;
        var submittedActionId = writeAttempt == WriteAttempt.DifferentAction ? Guid.NewGuid() : operationId;
        if (writeAttempt == WriteAttempt.OtherActor)
        {
            var identity = (ClaimsIdentity)actor.Identity!;
            identity.RemoveClaim(identity.FindFirst("sub")!);
            identity.AddClaim(new Claim("sub", seed.Id));
        }
        Assert.Equal(granted, await writer.ApplyAsync(actor, proofId, submittedActionId, default));
        if (pending is not null) await pending.CommitAsync();
        if (writeAttempt == WriteAttempt.CommitFirst)
        {
            Assert.Null(probe.BeforeCommit);
            await Logout();
            Assert.True(await revocations.IsRevokedAsync(partition, login, default));
        }
        if (granted || writeAttempt is WriteAttempt.WithdrawnBeforeCommit or WriteAttempt.RevokedAfterSave)
            Assert.True(release.ObservedWrites);
        Assert.False(await writer.ApplyAsync(actor, proofId, operationId, default));

        await using var auditScope = fixture.Services.CreateAsyncScope();
        var auditDb = auditScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var grants = await auditDb.ApplicationGrants.AsNoTracking().ToListAsync();
        Assert.Equal(granted ? 2 : 0, grants.Count);
        Assert.All(grants, row => Assert.True(row.UserId == owner.Id && row.Enabled && row.Version == 1));
        var audit = await auditDb.SecurityEvents.AsNoTracking().Where(e => e.CorrelationId == requestId).ToListAsync();
        Assert.Equal(granted ? 3 : 0, audit.Count);
        if (granted)
        {
            string[] expected = [ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin];
            Assert.Equal(expected, grants.Select(g => g.ApplicationKey).Order(StringComparer.Ordinal));
            Assert.Equal(expected, audit.Where(e => e.EventType == "application.granted")
                .Select(e => e.TargetId).Order(StringComparer.Ordinal));
            Assert.Equal(requestId, Assert.Single(audit, e => e.EventType == "application.migration.completed").TargetId);
        }
        Assert.All(audit, e => Assert.Equal(owner.Id, e.ActorUserId));
        Assert.All(audit, e => Assert.Equal(operationId, JsonSerializer.Deserialize<JsonElement>(e.Metadata!).GetProperty("hostedActionId").GetGuid()));

        if (writeAttempt == WriteAttempt.Matches)
        {
            var receipt = new
            {
                phase = "receipt", requestId, requestSha256 = batch.ApprovedSha256, owner = owner.Id, excluded = seed.Id,
                current = JsonSerializer.Deserialize<JsonElement>(batch.CurrentOperatorsJson),
                baseline = JsonSerializer.Deserialize<JsonElement>(batch.Baseline)
            };
            async Task Inspect(object input, bool matches)
            {
                var output = new StringWriter();
                var status = await ApplicationGrantAuditCommand.RunAsync(db.Database.GetConnectionString(),
                    new StringReader(JsonSerializer.Serialize(input)), output, inspectSingle: true);
                Assert.Equal(matches ? 0 : 2, status);
                var result = JsonSerializer.Deserialize<JsonElement>(output.ToString());
                Assert.Equal(matches, result.GetProperty("receiptMatches").GetBoolean());
                Assert.Single(result.EnumerateObject());
            }
            await Inspect(receipt, true);
            await Inspect(receipt with { requestId = Guid.NewGuid().ToString("N") }, false);
            await Inspect(receipt with { requestSha256 = new string('0', 64) }, false);
            var completed = Assert.Single(audit, e => e.EventType == "application.migration.completed");
            var events = auditDb.SecurityEvents.Where(e => e.Id == completed.Id);
            var changed = completed.Metadata!.Replace(operationId.ToString(), Guid.NewGuid().ToString());
            await events.ExecuteUpdateAsync(update => update.SetProperty(e => e.Metadata, changed));
            await Inspect(receipt, false);
            await events.ExecuteUpdateAsync(update => update.SetProperty(e => e.Metadata, completed.Metadata));
            var business = auditDb.ApplicationGrants.Where(g => g.ApplicationKey == ApplicationGrant.AccountAdmin);
            await business.ExecuteUpdateAsync(update => update.SetProperty(g => g.Version, 3L));
            await Inspect(receipt, false);
            await business.ExecuteUpdateAsync(update => update.SetProperty(g => g.Version, 1L));
            await events.ExecuteDeleteAsync();
            await Inspect(receipt, false);
        }
    }

    internal static async Task<SingleAdminBatch> CreateBatchAsync(PandaAuthDbContext db, string owner, string excluded, long now)
    {
        const string issuer = ApplicationGrantAuditCommand.Issuer;
        var mapping = JsonSerializer.Serialize(new { issuer, operators = new Dictionary<string, string> { [owner] = "read" } });
        var output = new StringWriter();
        Assert.Equal(2, await ApplicationGrantAuditCommand.RunAsync(db.Database.GetConnectionString(),
            new StringReader(mapping), output));
        var baseline = Encoding.UTF8.GetBytes(output.ToString());
        static string Digest(byte[] raw) => Convert.ToHexStringLower(SHA256.HashData(raw));
        var requestId = Guid.NewGuid().ToString("N");
        var live = new SingleAdminMigrationRequest.Deployment("aliyun-fleet", issuer, new string('a', 64), new string('b', 64));
        var request = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, purpose = "account-single-admin-migration-request", requestId, issuedAt = now, expiresAt = now + 600,
            environment = live.Environment, issuer, artifactSha256 = live.ArtifactSha256, configSha256 = live.ConfigSha256,
            baselineSha256 = Digest(baseline), ownerSha256 = Digest(Encoding.UTF8.GetBytes(owner)),
            excludedSha256 = Digest(Encoding.UTF8.GetBytes(excluded)), grant = new[] { "account-admin", "identity-admin" },
            exclude = new[] { "identity-admin" }, expectedVersion = 0
        });
        return new SingleAdminBatch(owner, excluded, Digest(request), live, request, baseline, mapping);
    }
}
