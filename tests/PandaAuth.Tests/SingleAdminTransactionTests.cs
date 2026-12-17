using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SingleAdminTransactionTests
{
    private sealed class Release(PandaAuthDbContext db, SingleAdminBatch batch, bool withdraw) : ISingleAdminRelease
    {
        public bool ObservedWrites { get; private set; }
        public async Task<SingleAdminBatch?> ReadApprovedAsync(CancellationToken ct)
        {
            ObservedWrites = await db.ApplicationGrants.AsNoTracking().CountAsync(ct) == 2;
            return withdraw && ObservedWrites ? null : batch;
        }
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ApprovalWithdrawalBeforeCommitRollsBackBothGrantsAndAudit(bool withdraw)
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var clock = TimeProvider.System;
        var hash = new Argon2idPasswordHasher();
        var users = new UserService(db, hash, clock);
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
        var actor = new ClaimsPrincipal(new ClaimsIdentity([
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
        var release = new Release(db, batch, withdraw);
        var proofs = new MfaOperationGrantService(new MfaChallengeStore(db, clock),
            new TotpFactorService(db, protector, clock), db, users, hash, clock);
        var migration = new SingleAdminMigration(db, config, release, proofs, clock);
        var digest = await migration.ReviewAsync(actor, default);
        Assert.Equal(batch.ApprovedSha256, digest);
        var action = new HostedAdminAction(Guid.NewGuid(), MfaOperations.AdminMigrateOwnGrants, owner.Id,
            null, owner.Id, Guid.NewGuid().ToString("N"), new string('A', 64), new string('b', 43),
            MigrationDigest: digest);
        var stale = await migration.ConfirmAsync(action with { MigrationDigest = new string('0', 64) },
            TestGrants.TotpCode(secret), password, default);
        Assert.Null(stale.Issued);
        var (proof, _) = await migration.ConfirmAsync(action, TestGrants.TotpCode(secret), password, default);
        Assert.NotNull(proof);
        Assert.Equal(!withdraw, await migration.ApplyAsync(actor, proof.GrantId, action.Id, default));
        Assert.True(release.ObservedWrites);
        Assert.False(await migration.ApplyAsync(actor, proof.GrantId, action.Id, default));
        var grants = await db.ApplicationGrants.AsNoTracking().ToListAsync();
        Assert.Equal(withdraw ? 0 : 2, grants.Count);
        Assert.All(grants, row => Assert.True(row.UserId == owner.Id && row.Enabled && row.Version == 1));
        var audit = await db.SecurityEvents.AsNoTracking().Where(e => e.CorrelationId == requestId).ToListAsync();
        Assert.Equal(withdraw ? 0 : 3, audit.Count);
        Assert.All(audit, e => Assert.Equal(owner.Id, e.ActorUserId));
        Assert.All(audit, e => Assert.Equal(action.Id, JsonSerializer.Deserialize<JsonElement>(e.Metadata!).GetProperty("hostedActionId").GetGuid()));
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
