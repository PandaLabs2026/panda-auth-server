using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Tokens;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES")))
            Skip = "Set PANDA_AUTH_TEST_POSTGRES to a disposable local PostgreSQL admin connection.";
    }
}

public class UserStoreMigrationTests
{
    private const string PreviousMigration = "20260919162138_AddVerificationCodes";
    private const string UserStoreCutoverMigration = "20260920040410_SelfBuiltUserStore";

    [PostgresFact]
    public async Task TokenRevocation_RecordsSecurityEventWithoutTokenContent()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.Database.MigrateAsync();
        db.Set<OpenIddictEntityFrameworkCoreToken>().Add(new OpenIddictEntityFrameworkCoreToken
        {
            Id = "revocation-token",
            Subject = "revocation-user",
            Status = OpenIddict.Abstractions.OpenIddictConstants.Statuses.Valid,
            Type = "refresh_token",
        });
        await db.SaveChangesAsync();

        var events = new SecurityEventWriter(db, TimeProvider.System);
        await new TokenRevocationService(db, events).RevokeUserTokensAsync("revocation-user");

        db.ChangeTracker.Clear();
        Assert.Equal(OpenIddict.Abstractions.OpenIddictConstants.Statuses.Revoked,
            (await db.Set<OpenIddictEntityFrameworkCoreToken>().SingleAsync()).Status);
        var securityEvent = Assert.Single(await db.SecurityEvents.ToListAsync());
        Assert.Equal("user.tokens_revoked", securityEvent.EventType);
        Assert.Equal("revocation-user", securityEvent.UserId);
        Assert.DoesNotContain("revocation-token", securityEvent.Metadata ?? string.Empty);
    }

    [PostgresFact]
    public async Task SigningKeys_PrecreateSuccessorAndReuseEncryptionKeyOnRestart()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.Database.MigrateAsync();
        var options = new SigningKeyOptions { RotationIntervalDays = 1, ValidityDays = 16 };

        var first = await SigningKeyStore.LoadOrCreateAsync(fixture.ConnectionString, options);
        Assert.Equal(2, first.Count(item => item.Record.Use == KeyUse.Signing));
        var encryptionId = Assert.Single(first, item => item.Record.Use == KeyUse.Encryption).Record.KeyId;

        var restarted = await SigningKeyStore.LoadOrCreateAsync(fixture.ConnectionString, options);
        Assert.Equal(first.Select(item => item.Record.KeyId).Order(), restarted.Select(item => item.Record.KeyId).Order());
        Assert.Equal(encryptionId, Assert.Single(restarted, item => item.Record.Use == KeyUse.Encryption).Record.KeyId);
        Assert.All(first.Where(item => item.Record.Use == KeyUse.Signing), item =>
            Assert.True(item.Record.VerifyUntil >= item.Record.SigningEndsAt + TimeSpan.FromDays(14) + TimeSpan.FromMinutes(5)));
    }

    [PostgresFact]
    public async Task RegisteredApplicationsMigration_EnforcesUniqueKeyAndKeepsAuditAtomic()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        var migrations = db.Database.GetMigrations().ToList();
        var applicationMigration = migrations.FindIndex(name => name.EndsWith("_RegisteredApplications", StringComparison.Ordinal));
        Assert.True(applicationMigration > 0);
        var previous = migrations[applicationMigration - 1];
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync(previous);
        await db.Database.MigrateAsync();

        db.RegisteredApplications.Add(new RegisteredApplication
        {
            Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin",
        });
        await new AdminAuditWriter(db).RecordAsync(new AdminAuditLog
        {
            ActorUserId = "registration-actor", Action = "application.create",
            TargetType = "application", TargetId = "reporting",
        });

        await using var contender = fixture.Context();
        contender.RegisteredApplications.Add(new RegisteredApplication
        {
            Key = "reporting", DisplayName = "Duplicate", AdminUrl = "https://duplicate.example/admin",
        });
        var duplicate = await Assert.ThrowsAsync<DbUpdateException>(() =>
            new AdminAuditWriter(contender).RecordAsync(new AdminAuditLog
            {
                ActorUserId = "other-actor", Action = "application.create",
                TargetType = "application", TargetId = "reporting",
            }));
        var violation = Assert.IsType<PostgresException>(duplicate.InnerException);
        Assert.Equal(PostgresErrorCodes.UniqueViolation, violation.SqlState);
        Assert.Equal(RegisteredApplication.PrimaryKey, violation.ConstraintName);
        Assert.Equal("Reporting", (await db.RegisteredApplications.AsNoTracking().SingleAsync()).DisplayName);
        Assert.Equal("registration-actor", (await db.AdminAuditLogs.AsNoTracking().SingleAsync()).ActorUserId);

        await migrator.MigrateAsync(previous);
        Assert.Equal(1, await db.AdminAuditLogs.CountAsync());
        Assert.DoesNotContain(migrations[applicationMigration], await db.Database.GetAppliedMigrationsAsync());
    }

    [PostgresFact]
    public async Task ApplicationBindingsMigration_EnforcesUniqueOwnershipAcrossApplications()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.Database.MigrateAsync();
        db.RegisteredApplications.AddRange(
            new RegisteredApplication { Key = "one", DisplayName = "One", AdminUrl = "https://one.example/admin" },
            new RegisteredApplication { Key = "two", DisplayName = "Two", AdminUrl = "https://two.example/admin" });
        db.RegisteredApplicationBindings.Add(new RegisteredApplicationBinding
        {
            ApplicationKey = "one", Kind = RegisteredApplicationBinding.Resource, Identifier = "test-api",
        });
        await db.SaveChangesAsync();

        await using var competitor = fixture.Context();
        competitor.RegisteredApplicationBindings.Add(new RegisteredApplicationBinding
        {
            ApplicationKey = "two", Kind = RegisteredApplicationBinding.Resource, Identifier = "test-api",
        });
        var duplicate = await Assert.ThrowsAsync<DbUpdateException>(() => competitor.SaveChangesAsync());
        var error = Assert.IsType<PostgresException>(duplicate.InnerException);
        Assert.Equal(PostgresErrorCodes.UniqueViolation, error.SqlState);
        Assert.Equal(RegisteredApplicationBinding.PrimaryKey, error.ConstraintName);
        Assert.Equal("one", (await db.RegisteredApplicationBindings.AsNoTracking().SingleAsync()).ApplicationKey);
    }

    [PostgresFact]
    public async Task ApplicationLifecycle_RejectsStaleBindingAndAuditAfterConcurrentActivation()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var winner = fixture.Context();
        var migrations = winner.Database.GetMigrations().ToList();
        var lifecycle = migrations.FindIndex(name => name.EndsWith("_ApplicationLifecycle", StringComparison.Ordinal));
        Assert.True(lifecycle > 0);
        var migrator = winner.GetService<IMigrator>();
        await migrator.MigrateAsync(migrations[lifecycle - 1]);
        await winner.Database.ExecuteSqlRawAsync("""
            INSERT INTO panda_registered_applications ("Key", "DisplayName", "AdminUrl", "Status")
            VALUES ('reporting', 'Reporting', 'https://reports.example/admin', 'draft')
            """);
        await migrator.MigrateAsync(migrations[lifecycle]);
        var activated = await winner.RegisteredApplications.SingleAsync();
        Assert.Equal(Guid.Empty, activated.Revision);

        await using var stale = fixture.Context();
        var edited = await stale.RegisteredApplications.SingleAsync();
        stale.RegisteredApplicationBindings.Add(new RegisteredApplicationBinding
        {
            ApplicationKey = "reporting", Kind = RegisteredApplicationBinding.Resource, Identifier = "reports-api",
        });
        edited.Revision = Guid.NewGuid();

        activated.Status = RegisteredApplication.EnabledStatus;
        activated.Revision = Guid.NewGuid();
        await winner.SaveChangesAsync();
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            new AdminAuditWriter(stale).RecordAsync(new AdminAuditLog
            {
                ActorUserId = "stale-admin", Action = "application.bind",
                TargetType = "application", TargetId = "reporting",
            }));

        Assert.Empty(await winner.RegisteredApplicationBindings.AsNoTracking().ToListAsync());
        Assert.Empty(await winner.AdminAuditLogs.AsNoTracking().ToListAsync());
        Assert.Equal(RegisteredApplication.EnabledStatus,
            (await winner.RegisteredApplications.AsNoTracking().SingleAsync()).Status);
    }

    [PostgresFact]
    public async Task ApplicationRoleCatalog_EnforcesApplicationOwnershipAndCleansDelegationOnRevocation()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.Database.MigrateAsync();
        db.RegisteredApplications.AddRange(
            new RegisteredApplication { Key = "reporting", DisplayName = "Reporting", AdminUrl = "https://reports.example/admin" },
            new RegisteredApplication { Key = "billing", DisplayName = "Billing", AdminUrl = "https://billing.example/admin" });
        var user = new PandaUser { UserName = "operator" };
        db.Users.Add(user);
        db.RegisteredApplicationAdministrators.Add(new() { ApplicationKey = "reporting", Subject = user.Id });
        db.RegisteredApplicationBindings.Add(new()
        {
            ApplicationKey = "billing", Kind = RegisteredApplicationBinding.Resource, Identifier = "billing-api",
        });
        db.RegisteredApplicationRoles.AddRange(
            new RegisteredApplicationRole { ApplicationKey = "reporting", RoleKey = "admin", DisplayName = "Reporting admin" },
            new RegisteredApplicationRole { ApplicationKey = "billing", RoleKey = "admin", DisplayName = "Billing admin" });
        await db.SaveChangesAsync();

        await using var crossApp = fixture.Context();
        crossApp.RegisteredApplicationRoleResources.Add(new()
        {
            ApplicationKey = "reporting", RoleKey = "admin", Audience = "billing-api",
        });
        var rejection = await Assert.ThrowsAsync<DbUpdateException>(() => crossApp.SaveChangesAsync());
        Assert.Equal(RegisteredApplicationRoleResource.BindingForeignKey,
            Assert.IsType<PostgresException>(rejection.InnerException).ConstraintName);
        db.RegisteredApplicationRoleResources.Add(new()
        {
            ApplicationKey = "billing", RoleKey = "admin", Audience = "billing-api",
        });
        await db.SaveChangesAsync();
        crossApp.ChangeTracker.Clear();
        crossApp.RegisteredApplicationBindings.Remove(await crossApp.RegisteredApplicationBindings.SingleAsync());
        var resourceInUse = await Assert.ThrowsAsync<DbUpdateException>(() => crossApp.SaveChangesAsync());
        Assert.Equal(RegisteredApplicationRoleResource.BindingForeignKey,
            Assert.IsType<PostgresException>(resourceInUse.InnerException).ConstraintName);
        crossApp.ChangeTracker.Clear();
        crossApp.RegisteredApplicationRoleDelegations.Add(new()
        {
            ApplicationKey = "billing", RoleKey = "admin", Subject = user.Id,
        });
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation,
            Assert.IsType<PostgresException>((await Assert.ThrowsAsync<DbUpdateException>(() =>
                crossApp.SaveChangesAsync())).InnerException).SqlState);

        db.RegisteredApplicationRoleDelegations.Add(new() { ApplicationKey = "reporting", RoleKey = "admin", Subject = user.Id });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        db.RegisteredApplicationAdministrators.Remove(await db.RegisteredApplicationAdministrators.SingleAsync());
        await db.SaveChangesAsync();
        Assert.Empty(await db.RegisteredApplicationRoleDelegations.ToListAsync());
        Assert.Equal(2, await db.RegisteredApplicationRoles.CountAsync());
    }

    [PostgresFact]
    public async Task ApplicationRoleDescriptions_PreservesPreexistingRoleAndItsResource()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        var previous = db.Database.GetMigrations().Single(name => name.EndsWith("_ApplicationRoleGrants", StringComparison.Ordinal));
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync(previous);
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO panda_registered_applications ("Key", "DisplayName", "AdminUrl", "Status", "Revision")
              VALUES ('reporting', 'Reports', 'https://reports.example/admin', 'draft', gen_random_uuid());
            INSERT INTO panda_application_bindings ("ApplicationKey", "Kind", "Identifier")
              VALUES ('reporting', 'resource', 'reports-api');
            INSERT INTO panda_application_roles ("ApplicationKey", "RoleKey", "DisplayName", "Protected")
              VALUES ('reporting', 'reviewer', 'Reviewer', false);
            INSERT INTO panda_application_role_resources ("ApplicationKey", "RoleKey", "Audience", "Kind")
              VALUES ('reporting', 'reviewer', 'reports-api', 'resource');
            """);

        await db.Database.MigrateAsync();
        var role = await db.RegisteredApplicationRoles.Include(item => item.Resources).SingleAsync();
        Assert.Null(role.Description);
        Assert.Equal("reports-api", Assert.Single(role.Resources).Audience);
        role.Description = "Reviews reports";
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        Assert.Equal("Reviews reports", (await db.RegisteredApplicationRoles.SingleAsync()).Description);

        db.ChangeTracker.Clear();
        await migrator.MigrateAsync(previous);
        await db.Database.MigrateAsync();
        var roundTrip = await db.RegisteredApplicationRoles.Include(item => item.Resources).SingleAsync();
        Assert.Equal("Reviewer", roundTrip.DisplayName);
        Assert.Equal("reports-api", Assert.Single(roundTrip.Resources).Audience);
        Assert.Null(roundTrip.Description);
    }

    [PostgresFact]
    public async Task ApplicationRoleQualifications_RetainsOrdinaryGrantAcrossMigration()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        var previous = db.Database.GetMigrations().Single(name => name.EndsWith("_ApplicationRoleDescriptions", StringComparison.Ordinal));
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync(previous);
        var account = new PandaUser { UserName = "fixture-reviewer", EmailConfirmed = true };
        db.Users.Add(account);
        db.RegisteredApplications.Add(new()
        {
            Key = "sample", DisplayName = "Sample", AdminUrl = "https://sample.example.test/admin",
        });
        db.RegisteredApplicationRoles.Add(new() { ApplicationKey = "sample", RoleKey = "viewer", DisplayName = "Viewer" });
        await db.SaveChangesAsync();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO panda_application_role_grants ("ApplicationKey", "RoleKey", "Subject")
            VALUES ('sample', 'viewer', {account.Id});
            """);

        await db.Database.MigrateAsync();
        var grant = await db.RegisteredApplicationRoleGrants.SingleAsync();
        Assert.Null(grant.QualificationId);
        Assert.Null(grant.QualificationProvider);
        grant.QualificationId = Guid.NewGuid();
        grant.QualificationProvider = new string('a', 64);
        await db.SaveChangesAsync();

        db.ChangeTracker.Clear();
        await migrator.MigrateAsync(previous);
        await db.Database.MigrateAsync();
        var afterRoundTrip = await db.RegisteredApplicationRoleGrants.SingleAsync();
        Assert.Equal(account.Id, afterRoundTrip.Subject);
        Assert.Equal("viewer", afterRoundTrip.RoleKey);
        Assert.Null(afterRoundTrip.QualificationId);
        Assert.Null(afterRoundTrip.QualificationProvider);
    }

    [Fact]
    public void ModelSnapshotMatchesRuntimeModel()
    {
        using var db = new DesignTimeDbContextFactory().CreateDbContext([]);
        Assert.False(db.Database.HasPendingModelChanges());
    }

    [PostgresTheory]
    [InlineData(-1)]
    [InlineData(60)]
    public async Task OnlineKeyMigration_PreservesLegacyPrivateKeyAndExtendsVerificationWithoutSigning(int remainingDays)
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        // 严格取 lifecycle 之前的最后一个迁移（删表批在其后，不能被选为上一版）。
        var previous = db.Database.GetMigrations().TakeWhile(name => name != "20261025074425_OnlineSigningKeyLifecycle").Last();
        await db.GetService<IMigrator>().MigrateAsync(previous);
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var privateKey = rsa.ExportPkcs8PrivateKey();
        var before = DateTimeOffset.UtcNow;
        var notAfter = before.AddDays(remainingDays);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO signing_keys ("KeyId", "Use", "Algorithm", "PrivateKey", "NotBefore", "NotAfter", "Retired")
            VALUES ('legacy-test', 'sig', 'RS256', {privateKey}, {before.AddDays(-90)}, {notAfter}, true)
            """);
        await db.Database.MigrateAsync();
        var legacy = await db.SigningKeys.SingleAsync();
        Assert.Equal(privateKey, legacy.PrivateKey);
        Assert.Null(legacy.SigningStartsAt);
        Assert.Null(legacy.SigningEndsAt);
        Assert.Equal(notAfter.UtcTicks / 10, legacy.NotAfter.UtcTicks / 10); // PostgreSQL timestamps have microsecond precision.
        Assert.True(legacy.VerifyUntil >= legacy.NotAfter);
        Assert.True(legacy.VerifyUntil >= before.AddDays(14).AddMinutes(5));
        var ring = new SigningKeyRing(fixture.ConnectionString, new(), TimeProvider.System);
        await ring.RefreshAsync();
        Assert.NotEqual(legacy.KeyId, ring.Signer().Key.KeyId);
        Assert.Contains(legacy.KeyId, ring.VerificationKeys().Select(key => key.KeyId));
    }

    [PostgresFact]
    public async Task EmptyDatabaseCanMigrateThroughEntireHistory()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.Database.MigrateAsync();
        Assert.Empty(await db.Users.ToListAsync());
        Assert.Empty(await db.Roles.ToListAsync());
        Assert.Empty(await db.UserRoles.ToListAsync());
    }

    [PostgresFact]
    public async Task DropWebAuthnCredentials_MigratesThroughEntireHistory_IncludesRetiredTable()
    {
        // 删表批（AUTH-DELIVERY-002）：全历史迁移贯通，panda_webauthn_credentials 在中间历史存在、终态消失。
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.GetService<IMigrator>().MigrateAsync("20261025074425_OnlineSigningKeyLifecycle");
        var connection = db.Database.GetDbConnection();
        await connection.OpenAsync();
        using var check = ((Npgsql.NpgsqlConnection)connection).CreateCommand();
        check.CommandText = "SELECT to_regclass('panda_webauthn_credentials') IS NOT NULL";
        var existedBefore = (bool)((Npgsql.NpgsqlCommand)check).ExecuteScalar()!;
        await db.GetService<IMigrator>().MigrateAsync("20261026120000_DropWebAuthnCredentials");
        check.CommandText = "SELECT to_regclass('panda_webauthn_credentials') IS NOT NULL";
        var existsAfter = (bool)((Npgsql.NpgsqlCommand)check).ExecuteScalar()!;
        Assert.True(existedBefore);
        Assert.False(existsAfter);
    }

    [PostgresFact]
    public async Task MigrationPreservesAccountsMembershipsAndOpenIddictSubjects_WithoutDualWrites()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.GetService<IMigrator>().MigrateAsync(PreviousMigration);
        var hash = new Argon2idPasswordHasher().Hash("Legacy!Password123");
        await SeedLegacyAsync(db, hash);
        await db.GetService<IMigrator>().MigrateAsync(UserStoreCutoverMigration);

        var user = await db.Users.SingleAsync();
        Assert.Equal("legacy-user", user.Id);
        Assert.Equal("LEGACY", user.NormalizedUserName);
        Assert.Equal("LEGACY@EXAMPLE.COM", user.NormalizedEmail);
        Assert.Equal(hash, user.PasswordHash);
        Assert.Equal("security-stamp", user.SecurityStamp);
        Assert.Equal("concurrency-stamp", user.ConcurrencyStamp);
        Assert.Equal(3, user.AccessFailedCount);
        Assert.True(user.LockoutEnabled);
        Assert.Equal(DateTimeOffset.Parse("2026-09-21T00:00:00Z"), user.LockoutEnd);
        Assert.True(user.EmailConfirmed);
        Assert.True(user.TwoFactorEnabled);
        Assert.Equal("legacy-role", (await db.Roles.SingleAsync()).Id);
        Assert.Equal("legacy-user", (await db.UserRoles.SingleAsync()).UserId);
        Assert.Equal("legacy-user", (await db.Set<OpenIddictEntityFrameworkCoreToken>().SingleAsync()).Subject);
        Assert.Equal("legacy-user", (await db.Set<OpenIddictEntityFrameworkCoreAuthorization>().SingleAsync()).Subject);
        Assert.True(await db.Database.SqlQueryRaw<bool>("""
            SELECT NOT EXISTS (
                SELECT "Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail",
                    "EmailConfirmed", "PasswordHash", "SecurityStamp", "ConcurrencyStamp",
                    "LockoutEnabled", "LockoutEnd", "AccessFailedCount", "Nickname", "AvatarUrl",
                    "Status", "RegisterChannel", "Region", "CreatedAt", "UpdatedAt" FROM "AspNetUsers"
                EXCEPT
                SELECT "Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail",
                    "EmailConfirmed", "PasswordHash", "SecurityStamp", "ConcurrencyStamp",
                    "LockoutEnabled", "LockoutEnd", "AccessFailedCount", "Nickname", "AvatarUrl",
                    "Status", "RegisterChannel", "Region", "CreatedAt", "UpdatedAt" FROM panda_users
            ) AS "Value"
            """).SingleAsync());
        Assert.Equal(1, await db.Database.SqlQueryRaw<int>("""SELECT count(*)::int AS "Value" FROM "AspNetUserTokens" """).SingleAsync());

        await db.Database.ExecuteSqlRawAsync("""UPDATE panda_users SET "Nickname" = 'new store only'""");
        Assert.Equal("legacy nickname", await db.Database.SqlQueryRaw<string>("""SELECT "Nickname" AS "Value" FROM "AspNetUsers" """).SingleAsync());
        // Observation tables remain readable, but accidental old binaries must fail closed.
        await Assert.ThrowsAsync<PostgresException>(() => db.Database.ExecuteSqlRawAsync(
            """UPDATE "AspNetUsers" SET "Nickname" = 'must fail'"""));

        await db.GetService<IMigrator>().MigrateAsync("AspNetLegacyTablesDrop");
        Assert.False(await db.Database.SqlQueryRaw<bool>("""
            SELECT to_regclass('"AspNetUsers"') IS NOT NULL AS "Value"
            """).SingleAsync());
    }

    [PostgresFact]
    public async Task DuplicateLegacyEmailAbortsAtomically_WithoutDeletingSource()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var db = fixture.Context();
        await db.GetService<IMigrator>().MigrateAsync(PreviousMigration);
        await SeedLegacyAsync(db, new Argon2idPasswordHasher().Hash("Legacy!Password123"));
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "AspNetUsers" ("Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail",
                "EmailConfirmed", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled",
                "AccessFailedCount", "Status", "RegisterChannel", "CreatedAt", "UpdatedAt")
            VALUES ('duplicate', 'duplicate', 'DUPLICATE', 'legacy@example.com', 'LEGACY@EXAMPLE.COM',
                false, false, false, true, 0, 0, 0, now(), now())
            """);
        await Assert.ThrowsAsync<PostgresException>(() => db.Database.MigrateAsync());
        Assert.Equal(2, await db.Database.SqlQueryRaw<int>("""SELECT count(*)::int AS "Value" FROM "AspNetUsers" """).SingleAsync());
        Assert.False(await db.Database.SqlQueryRaw<bool>("""SELECT to_regclass('panda_users') IS NOT NULL AS "Value" """).SingleAsync());
        // Transaction rollback must also undo the observation write guard.
        Assert.Equal(1, await db.Database.ExecuteSqlRawAsync("""UPDATE "AspNetUsers" SET "Nickname" = 'still writable' WHERE "Id" = 'duplicate'"""));
    }

    [PostgresFact]
    public async Task ConcurrentLoginFailuresAreNotLost_AndUniqueIndexesProtectDirectWrites()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var setup = fixture.Context();
        await setup.Database.MigrateAsync();
        using var provider = fixture.Services();
        using var scope1 = provider.CreateScope();
        using var scope2 = provider.CreateScope();
        var first = scope1.ServiceProvider.GetRequiredService<UserService>();
        var second = scope2.ServiceProvider.GetRequiredService<UserService>();
        var user = new PandaUser { UserName = "alice", Email = "alice@example.com" };
        Assert.True((await first.CreateAsync(user, "Strong!Pass123")).Succeeded);
        var stale = (await second.FindByIdAsync(user.Id))!;
        await Task.WhenAll(
            scope1.ServiceProvider.GetRequiredService<LoginSessionService>().CheckPasswordSignInAsync(user, "wrong", true),
            scope2.ServiceProvider.GetRequiredService<LoginSessionService>().CheckPasswordSignInAsync(stale, "wrong", true));
        Assert.Equal(2, (await setup.Users.SingleAsync()).AccessFailedCount);
        setup.Users.Add(new PandaUser { UserName = "other", NormalizedUserName = "OTHER", NormalizedEmail = "ALICE@EXAMPLE.COM" });
        await Assert.ThrowsAsync<DbUpdateException>(() => setup.SaveChangesAsync());
    }

    [PostgresFact]
    public async Task ConcurrentInvalidPasswordResetAttempts_AreAtomicAndCapped()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var setup = fixture.Context();
        await setup.Database.MigrateAsync();
        var proofReadBarrier = new PasswordResetReadBarrier(AccountVerificationService.MaxAttempts + 3);
        using var provider = fixture.Services(includeAccountVerification: true, proofReadBarrier);
        var user = await CreateUserAsync(provider, "attempts@example.com");
        var proof = new PasswordResetRequest
        {
            SubjectId = user.Id,
            NormalizedTarget = "ATTEMPTS@EXAMPLE.COM",
            TokenHash = VerificationHasher.TokenHash("correct-token"),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(AccountVerificationService.TokenTtlMinutes),
        };
        setup.PasswordResetRequests.Add(proof);
        await setup.SaveChangesAsync();

        var scopes = Enumerable.Range(0, AccountVerificationService.MaxAttempts + 3)
            .Select(_ => provider.CreateAsyncScope())
            .ToArray();
        try
        {
            var results = await Task.WhenAll(scopes.Select(scope =>
                scope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                    .ConsumePasswordResetAsync("attempts@example.com", "wrong-token", "NewStrong!Pass456")));

            Assert.All(results, result => Assert.False(result.Succeeded));
        }
        finally
        {
            foreach (var scope in scopes)
                await scope.DisposeAsync();
        }

        Assert.Equal(AccountVerificationService.MaxAttempts + 3, proofReadBarrier.Reads);
        await using var verify = fixture.Context();
        var stored = await verify.PasswordResetRequests.SingleAsync(request => request.Id == proof.Id);
        Assert.Equal(AccountVerificationService.MaxAttempts, stored.Attempts);
        Assert.Null(stored.ConsumedAt);
    }

    [PostgresFact]
    public async Task ConcurrentValidPasswordReset_ClaimsProofBeforeOneAccountMutation()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var setup = fixture.Context();
        await setup.Database.MigrateAsync();
        var proofReadBarrier = new PasswordResetReadBarrier(2);
        using var provider = fixture.Services(includeAccountVerification: true, proofReadBarrier);
        var user = await CreateUserAsync(provider, "consume@example.com");
        var proof = new PasswordResetRequest
        {
            SubjectId = user.Id,
            NormalizedTarget = "CONSUME@EXAMPLE.COM",
            TokenHash = VerificationHasher.TokenHash("correct-token"),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(AccountVerificationService.TokenTtlMinutes),
        };
        setup.PasswordResetRequests.Add(proof);
        await setup.SaveChangesAsync();

        var passwords = new[] { "FirstStrong!Pass456", "SecondStrong!Pass789" };
        await using var firstScope = provider.CreateAsyncScope();
        await using var secondScope = provider.CreateAsyncScope();
        var results = await Task.WhenAll(
            firstScope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                .ConsumePasswordResetAsync("consume@example.com", "correct-token", passwords[0]),
            secondScope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                .ConsumePasswordResetAsync("consume@example.com", "correct-token", passwords[1]));

        var winner = Assert.Single(results.Select((result, index) => (result, index)), item => item.result.Succeeded);
        var loser = Assert.Single(results, result => !result.Succeeded);
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, loser.Error);
        Assert.Equal(2, proofReadBarrier.Reads);

        await using var verify = fixture.Context();
        var storedProof = await verify.PasswordResetRequests.SingleAsync(request => request.Id == proof.Id);
        var storedUser = await verify.Users.SingleAsync(candidate => candidate.Id == user.Id);
        Assert.NotNull(storedProof.ConsumedAt);
        Assert.Equal(PasswordVerificationOutcome.Success,
            new Argon2idPasswordHasher().Verify(storedUser.PasswordHash, passwords[winner.index]));
        Assert.Equal(PasswordVerificationOutcome.Failed,
            new Argon2idPasswordHasher().Verify(storedUser.PasswordHash, passwords[1 - winner.index]));
    }

    [PostgresFact]
    public async Task FailedEmailChangeMutation_RollsBackTokenClaim()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var setup = fixture.Context();
        await setup.Database.MigrateAsync();
        using var provider = fixture.Services(includeAccountVerification: true);
        var user = await CreateUserAsync(provider, "rollback-email@example.com");
        var token = "rollback-email-token";
        setup.EmailVerifications.Add(new EmailVerification
        {
            Purpose = AccountVerificationPurpose.EmailChange,
            SubjectId = user.Id,
            NormalizedTarget = "TAKEN-EMAIL@EXAMPLE.COM",
            TokenHash = VerificationHasher.TokenHash(token),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(AccountVerificationService.TokenTtlMinutes),
        });
        await setup.SaveChangesAsync();
        await CreateUserAsync(provider, "taken-email@example.com");

        await using var scope = provider.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        var rejected = await service.ConsumeEmailChangeAsync(
            user.Id, "taken-email@example.com", token);
        Assert.Equal(AccountVerificationError.DuplicateEmail, rejected.Error);

        await using (var remove = fixture.Context())
        {
            remove.Users.Remove(await remove.Users.SingleAsync(candidate => candidate.Email == "taken-email@example.com"));
            await remove.SaveChangesAsync();
        }

        var retried = await service.ConsumeEmailChangeAsync(
            user.Id, "taken-email@example.com", token);
        Assert.True(retried.Succeeded);
    }

    [PostgresFact]
    public async Task FailedPasswordResetMutation_RollsBackTokenClaim()
    {
        await using var fixture = await TestDatabase.CreateAsync();
        await using var setup = fixture.Context();
        await setup.Database.MigrateAsync();
        using var provider = fixture.Services(includeAccountVerification: true);
        var user = await CreateUserAsync(provider, "rollback-password@example.com");
        await using (var unconfirm = fixture.Context())
        {
            var storedUser = await unconfirm.Users.SingleAsync(candidate => candidate.Id == user.Id);
            storedUser.EmailConfirmed = false;
            await unconfirm.SaveChangesAsync();
        }
        var token = "rollback-password-token";
        setup.PasswordResetRequests.Add(new PasswordResetRequest
        {
            SubjectId = user.Id,
            NormalizedTarget = "ROLLBACK-PASSWORD@EXAMPLE.COM",
            TokenHash = VerificationHasher.TokenHash(token),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(AccountVerificationService.TokenTtlMinutes),
        });
        await setup.SaveChangesAsync();

        await using var firstScope = provider.CreateAsyncScope();
        var firstService = firstScope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        var rejected = await firstService.ConsumePasswordResetAsync(
            user.Email!, token, "Recovered!Pass456");
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, rejected.Error);

        await using (var confirm = fixture.Context())
        {
            var storedUser = await confirm.Users.SingleAsync(candidate => candidate.Id == user.Id);
            storedUser.EmailConfirmed = true;
            await confirm.SaveChangesAsync();
        }

        await using var secondScope = provider.CreateAsyncScope();
        var secondService = secondScope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var retried = await secondService.ConsumePasswordResetAsync(
            user.Email!, token, "Recovered!Pass456");
        Assert.True(retried.Succeeded);
    }

    private static async Task SeedLegacyAsync(PandaAuthDbContext db, string hash)
    {
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "AspNetUsers" ("Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail",
                "EmailConfirmed", "PasswordHash", "SecurityStamp", "ConcurrencyStamp", "LockoutEnabled",
                "LockoutEnd", "AccessFailedCount", "Nickname", "AvatarUrl", "Status", "RegisterChannel",
                "Region", "CreatedAt", "UpdatedAt", "PhoneNumberConfirmed", "TwoFactorEnabled")
            VALUES ('legacy-user', 'legacy', 'LEGACY', 'legacy@example.com', 'LEGACY@EXAMPLE.COM',
                true, {hash}, 'security-stamp', 'concurrency-stamp', true, '2026-09-21T00:00:00Z',
                3, 'legacy nickname', 'https://example.com/avatar', 0, 0, 'CN',
                '2026-09-01T00:00:00Z', '2026-09-02T00:00:00Z', false, true);
            INSERT INTO "AspNetRoles" ("Id", "Name", "NormalizedName", "ConcurrencyStamp")
                VALUES ('legacy-role', 'admin', 'ADMIN', 'role-stamp');
            INSERT INTO "AspNetUserRoles" ("UserId", "RoleId") VALUES ('legacy-user', 'legacy-role');
            INSERT INTO "AspNetUserTokens" ("UserId", "LoginProvider", "Name", "Value")
                VALUES ('legacy-user', 'Authenticator', 'key', 'synthetic-legacy-key');
            INSERT INTO "OpenIddictAuthorizations" ("Id", "Subject", "Status", "Type")
                VALUES ('legacy-authorization', 'legacy-user', 'valid', 'permanent');
            INSERT INTO "OpenIddictTokens" ("Id", "Subject", "Status", "Type", "AuthorizationId")
                VALUES ('legacy-token', 'legacy-user', 'valid', 'refresh_token', 'legacy-authorization');
            """);
    }

    private sealed class TestDatabase(string connectionString) : IAsyncDisposable
    {
        public string ConnectionString => connectionString;

        public static async Task<TestDatabase> CreateAsync()
        {
            var admin = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("PANDA_AUTH_TEST_POSTGRES"));
            if (admin.Host is not ("127.0.0.1" or "localhost"))
                throw new InvalidOperationException("Migration tests require an explicitly configured local disposable PostgreSQL.");
            await using var connection = new NpgsqlConnection(admin.ConnectionString);
            await connection.OpenAsync();
            var name = "panda_store_test_" + Guid.NewGuid().ToString("N");
            await using var command = new NpgsqlCommand($"CREATE DATABASE \"{name}\"", connection);
            await command.ExecuteNonQueryAsync();
            admin.Database = name;
            return new TestDatabase(admin.ConnectionString);
        }
        public PandaAuthDbContext Context() => new(new DbContextOptionsBuilder<PandaAuthDbContext>()
            .UseNpgsql(connectionString).UseOpenIddict().Options);
        public ServiceProvider Services(
            bool includeAccountVerification = false,
            DbCommandInterceptor? interceptor = null)
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDbContext<PandaAuthDbContext>(o =>
            {
                o.UseNpgsql(connectionString).UseOpenIddict();
                if (interceptor is not null)
                    o.AddInterceptors(interceptor);
            });
            services.AddUserStore();
            if (includeAccountVerification)
            {
                services.AddSingleton<IEmailSender, NullEmailSender>();
                services.AddScoped<AccountVerificationService>();
            }
            return services.BuildServiceProvider();
        }
        public async ValueTask DisposeAsync()
        {
            await PostgresTestBoundary.DropOwnedDatabaseAsync(ConnectionString, "panda_store_test_");
        }
    }

    private sealed class NullEmailSender : IEmailSender
    {
        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => Task.CompletedTask;

        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct) => Task.CompletedTask;
    }

    private static async Task<PandaUser> CreateUserAsync(IServiceProvider provider, string email)
    {
        await using var scope = provider.CreateAsyncScope();
        var user = new PandaUser { UserName = email, Email = email, EmailConfirmed = true };
        Assert.True((await scope.ServiceProvider.GetRequiredService<UserService>()
            .CreateAsync(user, "Strong!Pass123")).Succeeded);
        return user;
    }

    private sealed class PasswordResetReadBarrier(int participants) : DbCommandInterceptor
    {
        private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int reads;
        public int Reads => Volatile.Read(ref reads);

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            DbDataReader result,
            CancellationToken cancellationToken = default)
        {
            if (!command.CommandText.Contains("panda_password_reset_requests", StringComparison.Ordinal) ||
                !command.CommandText.Contains("LIMIT 1", StringComparison.Ordinal))
                return await base.ReaderExecutedAsync(command, eventData, result, cancellationToken);

            if (Interlocked.Increment(ref reads) == participants)
                release.TrySetResult();
            await release.Task.WaitAsync(cancellationToken);
            return await base.ReaderExecutedAsync(command, eventData, result, cancellationToken);
        }
    }
}
