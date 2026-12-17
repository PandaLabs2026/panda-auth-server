using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Configuration;
using Xunit;

namespace PandaAuth.Tests;

public sealed class ApplicationGrantAuditTests
{
    [PostgresFact]
    public async Task SingleAdminScopeInspectsLiveGrantsWithoutProducingAnEnforcementReport()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var role = new PandaRole { Name = "admin", NormalizedName = "ADMIN" };
        db.Roles.Add(role);
        PandaUser Admin(string name)
        {
            var user = new PandaUser { Audience = AccountAudience.Platform, UserName = name,
                NormalizedUserName = name.ToUpperInvariant(), Email = name + "@example.test",
                NormalizedEmail = name.ToUpperInvariant() + "@EXAMPLE.TEST", EmailConfirmed = true };
            db.Users.Add(user);
            db.UserRoles.Add(new PandaUserRole { UserId = user.Id, RoleId = role.Id });
            return user;
        }
        var owner = Admin("owner");
        var seed = Admin("seed");
        await db.SaveChangesAsync();
        var current = new { issuer = ApplicationGrantAuditCommand.Issuer,
            operators = new Dictionary<string, string> { [owner.Id] = "edit" } };
        async Task<JsonElement> Inspect(object input, int expected, bool inspectSingle = true)
        {
            var output = new StringWriter();
            Assert.Equal(expected, await ApplicationGrantAuditCommand.RunAsync(db.Database.GetConnectionString(),
                new StringReader(JsonSerializer.Serialize(input)), output, inspectSingle: inspectSingle));
            return JsonSerializer.Deserialize<JsonElement>(output.ToString());
        }
        var baseline = await Inspect(current, 2, false);
        object Request(string phase) => new { baseline, current, owner = owner.Id, excluded = seed.Id, phase };
        Assert.True((await Inspect(Request("before"), 0)).GetProperty("scopeMatches").GetBoolean());
        var store = new ApplicationGrantStore(db, TimeProvider.System);
        async Task Grant(string id, string app) =>
            Assert.NotNull(await store.ChangeAsync(id, app, true, 0, "operator", default));
        await Grant(owner.Id, ApplicationGrant.AccountAdmin);
        await Inspect(Request("after"), 2);
        await Grant(owner.Id, ApplicationGrant.IdentityAdmin);
        var result = await Inspect(Request("after"), 0);
        Assert.False(result.TryGetProperty("reconciled", out _));
        Assert.False(result.TryGetProperty("differences", out _));
        await Grant(seed.Id, ApplicationGrant.IdentityAdmin);
        await Inspect(Request("after"), 2);
    }

    [Fact]
    public void SingleAdminScopeRequiresExactlyTwoOwnerGrantsAndAnUntouchedExcludedSubject()
    {
        var ops = new Dictionary<string, string[]> { ["owner"] = ["edit"] };
        var owner = new ApplicationGrantAuditCommand.Subject("owner", true, true, true, null, false, null, false);
        var seed = owner with { Id = "seed" };
        var initial = ApplicationGrantAuditCommand.Compare([owner, seed], ops);
        var baseline = new { issuer = ApplicationGrantAuditCommand.Issuer, accounts = 4, review = 3, differences = initial };
        JsonElement Request(string phase, string excluded = "seed") =>
            JsonSerializer.SerializeToElement(new { baseline, owner = "owner", excluded, phase });
        var after = Request("after");
        var applied = owner with { BusinessEnabled = true, BusinessVersion = 1, IdentityEnabled = true, IdentityVersion = 1 };
        var final = ApplicationGrantAuditCommand.Compare([applied, seed], ops);
        Assert.True(ApplicationGrantAuditCommand.SingleAdminMatches(Request("before"), 4, initial));
        Assert.True(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4, final));
        Assert.False(ApplicationGrantAuditCommand.Reconciled(after.GetProperty("baseline"), 4, final));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4, initial));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(Request("before"), 4, final));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(Request("after", "owner"), 4, final));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 5, final));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4, [.. final, final[0]]));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4,
            ApplicationGrantAuditCommand.Compare([applied, seed with { IdentityEnabled = true, IdentityVersion = 1 }], ops)));
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4,
            ApplicationGrantAuditCommand.Compare([applied with { BusinessVersion = 3 }, seed], ops)));
        ops["owner"] = ["publish"];
        Assert.False(ApplicationGrantAuditCommand.SingleAdminMatches(after, 4,
            ApplicationGrantAuditCommand.Compare([applied, seed], ops)));
    }

    [Fact]
    public void OnlyEffectiveUnrevokedPermissionsBecomeCandidates()
    {
        var ops = new Dictionary<string, string[]> { ["both"] = ["edit"], ["missing"] = ["read"], ["public"] = ["publish"] };
        var rows = ApplicationGrantAuditCommand.Compare([
            new("both", true, true, true, 2, false, null, false),
            new("missing-role", true, true, false, null, false, 1, true),
            new("ordinary", true, true, false, null, false, null, false),
            new("public", true, false, false, null, false, null, false),
            new("frozen", false, true, true, null, false, null, false)
        ], ops);
        Assert.Equal("identity-admin", Assert.Single(rows, r => r.Decision == "candidate").Application);
        Assert.Contains(rows, r => r.Subject == "both" && r.Decision == "review-revocation" && r.Version == 2);
        Assert.Contains(rows, r => r.Subject == "missing" && r.Decision == "unknown-subject");
        Assert.Contains(rows, r => r.Subject == "missing-role" && r.Decision == "unexpected-grant");
        Assert.DoesNotContain(rows, r => r.Subject == "ordinary");
        Assert.Equal(2, rows.Count(r => r.Decision == "review-ineligible"));
    }

    [Theory]
    [InlineData("other", "\"x\":\"read\"")]
    [InlineData("https://auth.pandacloud.cc/", "\"x\":\"admin\"")]
    [InlineData("https://auth.pandacloud.cc/", "\"x\":\"read\",\"x\":\"publish\"")]
    public void RejectsAmbiguousInput(string issuer, string operators)
    {
        Assert.Throws<InvalidDataException>(() => ApplicationGrantAuditCommand.Operators(
            "{\"issuer\":\"" + issuer + "\",\"operators\":{" + operators + "}}"));
    }

    [PostgresTheory]
    [InlineData("verified@example.test", "STALE@EXAMPLE.TEST")]
    [InlineData("malformed", "MALFORMED")]
    public async Task UnusableEmailBlocksCandidatesAndNewGrantsButNotRevocation(string email, string normalized)
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Platform, Email = email, NormalizedEmail = normalized,
            EmailConfirmed = true, UserName = "legacy", NormalizedUserName = "LEGACY" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var users = new UserService(db, new Argon2idPasswordHasher(), TimeProvider.System);
        Assert.Null(await users.FindByVerifiedEmailAsync(normalized, default));
        const string issuer = ApplicationGrantAuditCommand.Issuer;
        object[] snapshots = [
            new { issuer, operators = new Dictionary<string, string> { [user.Id] = "read" } },
            new { issuer, application = "cloud-console", requiredRoles = new[] { "cloud-admin" } },
            new { issuer, application = "pandamade-admin", staff = new Dictionary<string, long> { [user.Id] = 1 } }
        ];
        foreach (var snapshot in snapshots)
        {
            var report = new StringWriter();
            Assert.Equal(2, await ApplicationGrantAuditCommand.RunAsync(db.Database.GetConnectionString(),
                new StringReader(JsonSerializer.Serialize(snapshot)), report));
            Assert.DoesNotContain(email, report.ToString());
            var row = JsonSerializer.Deserialize<JsonElement>(report.ToString()).GetProperty("differences")[0];
            Assert.Equal("review-ineligible", row.GetProperty("Decision").GetString());
        }
        var store = new ApplicationGrantStore(db, TimeProvider.System);
        Task<ApplicationGrantState?> Change(bool enabled, long version) =>
            store.ChangeAsync(user.Id, ApplicationGrant.AccountAdmin, enabled, version, "operator", default);
        Assert.Null(await Change(true, 0));
        Assert.Empty(await db.SecurityEvents.ToListAsync());
        var current = await db.Users.SingleAsync();
        current.Email = "valid@example.test";
        current.NormalizedEmail = "VALID@EXAMPLE.TEST";
        await db.SaveChangesAsync();
        Assert.NotNull(await Change(true, 0));
        current.Email = email;
        current.NormalizedEmail = normalized;
        await db.SaveChangesAsync();
        Assert.Equal(new ApplicationGrantState(false, 2), await Change(false, 1));
        Assert.Null(await Change(true, 2));
    }

    [PostgresFact]
    public async Task PandaMadeAuditRequiresCurrentCloudStaffVersionAndDoesNotRestoreRevocations()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Platform, Email = "staff@example.test", NormalizedEmail = "STAFF@EXAMPLE.TEST",
            EmailConfirmed = true, UserName = "staff", NormalizedUserName = "STAFF" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var connection = db.Database.GetConnectionString();
        object Snapshot(string id, long version, string issuer = ApplicationGrantAuditCommand.Issuer) => new
        {
            issuer, application = "pandamade-admin", staff = new Dictionary<string, long> { [id] = version }
        };
        async Task<string> Audit(object input, int expected)
        {
            var output = new StringWriter();
            Assert.Equal(expected, await ApplicationGrantAuditCommand.RunAsync(connection,
                new StringReader(JsonSerializer.Serialize(input)), output));
            return output.ToString();
        }
        await Audit(Snapshot(user.Id, 1, "https://auth.pandamade.net/"), 1);
        await Audit(Snapshot(user.Id, 0), 1);
        Assert.Contains("unknown-subject", await Audit(Snapshot("absent", 1), 2));
        var baseline = JsonSerializer.Deserialize<JsonElement>(await Audit(Snapshot(user.Id, 4), 2));
        Assert.Equal("candidate", baseline.GetProperty("differences")[0].GetProperty("Decision").GetString());
        Assert.Empty(await db.ApplicationGrants.ToListAsync());
        var store = new ApplicationGrantStore(db, TimeProvider.System);
        Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.PandaMadeAdmin, true, 0, "operator", default));
        Task<int> Verify(object current) => ApplicationGrantAuditCommand.RunAsync(connection,
            new StringReader(JsonSerializer.Serialize(new { baseline, current })), TextWriter.Null, verify: true);
        Assert.Equal(0, await Verify(Snapshot(user.Id, 4)));
        Assert.Equal(2, await Verify(Snapshot(user.Id, 5)));
        Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.PandaMadeAdmin, false, 1, "operator", default));
        Assert.Contains("review-revocation", await Audit(Snapshot(user.Id, 4), 2));
        Assert.Equal(2, await Verify(Snapshot(user.Id, 4)));
    }

    [PostgresFact]
    public async Task ConsoleAuditSeparatesLauncherAdmissionFromRolesAndRejectsSilentRoleLoss()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Platform, Email = "cloud@example.test", NormalizedEmail = "CLOUD@EXAMPLE.TEST",
            EmailConfirmed = true, UserName = "cloud", NormalizedUserName = "CLOUD" };
        db.Users.Add(user);
        var role = new PandaRole { Name = "admin", NormalizedName = "ADMIN" };
        db.Roles.Add(role);
        db.UserRoles.Add(new PandaUserRole { UserId = user.Id, RoleId = role.Id });
        await db.SaveChangesAsync();
        var connection = db.Database.GetConnectionString();
        object Snapshot(params string[] roles) => new
        {
            issuer = ApplicationGrantAuditCommand.Issuer, application = "cloud-console", requiredRoles = roles
        };
        async Task<JsonElement> Audit(object snapshot)
        {
            var report = new StringWriter();
            Assert.Equal(2, await ApplicationGrantAuditCommand.RunAsync(connection,
                new StringReader(JsonSerializer.Serialize(snapshot)), report));
            return JsonSerializer.Deserialize<JsonElement>(report.ToString());
        }
        var blocked = await Audit(Snapshot("admin", "cloud-admin"));
        Assert.Equal("review-role-loss", blocked.GetProperty("differences")[0].GetProperty("Decision").GetString());
        var baseline = await Audit(Snapshot("cloud-admin"));
        Assert.Equal("candidate", baseline.GetProperty("differences")[0].GetProperty("Decision").GetString());
        Assert.Empty(await db.ApplicationGrants.ToListAsync());
        var store = new ApplicationGrantStore(db, TimeProvider.System);
        Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.CloudConsole, true, 0, "operator", default));
        Task<int> Verify(object current) => ApplicationGrantAuditCommand.RunAsync(connection,
            new StringReader(JsonSerializer.Serialize(new { baseline, current })), TextWriter.Null, verify: true);
        Assert.Equal(0, await Verify(Snapshot("cloud-admin")));
        Assert.Equal(2, await Verify(Snapshot("cloud-admin", "other")));
        Assert.Equal(2, await Verify(Snapshot("admin", "cloud-admin")));
        Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.CloudConsole, false, 1, "operator", default));
        Assert.Equal(2, await Verify(Snapshot("cloud-admin")));
        Assert.Equal(2, await db.SecurityEvents.CountAsync());
    }

    [PostgresFact]
    public async Task ReconcileRequiresExactFirstGrantAndUnchangedBusinessPermissions()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Platform, Email = "migration@example.test", NormalizedEmail = "MIGRATION@EXAMPLE.TEST",
            EmailConfirmed = true, UserName = "migration", NormalizedUserName = "MIGRATION" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var connection = db.Database.GetConnectionString();
        object Snapshot(string? permission) => new
        {
            issuer = ApplicationGrantAuditCommand.Issuer,
            operators = permission is null ? new Dictionary<string, string>() :
                new Dictionary<string, string> { [user.Id] = permission }
        };
        var report = new StringWriter();
        Assert.Equal(2, await ApplicationGrantAuditCommand.RunAsync(connection,
            new StringReader(JsonSerializer.Serialize(Snapshot("read"))), report));
        var baseline = JsonSerializer.Deserialize<JsonElement>(report.ToString());
        Assert.Equal("candidate", baseline.GetProperty("differences")[0].GetProperty("Decision").GetString());

        Task<int> Verify(string? permission) => ApplicationGrantAuditCommand.RunAsync(connection,
            new StringReader(JsonSerializer.Serialize(new { baseline, current = Snapshot(permission) })),
            TextWriter.Null, verify: true);
        Assert.Equal(2, await Verify(null));
        Assert.Equal(2, await Verify("read"));
        var store = new ApplicationGrantStore(db, TimeProvider.System);
        async Task Change(bool enabled, long version) =>
            Assert.NotNull(await store.ChangeAsync(user.Id, ApplicationGrant.AccountAdmin, enabled, version, "operator", default));
        await Change(true, 0);
        Assert.Equal(0, await Verify("read"));
        Assert.Equal(2, await Verify("read,publish"));
        await Change(false, 1);
        Assert.Equal(2, await Verify("read"));
        await Change(true, 2);
        Assert.Equal(2, await Verify("read"));
        Assert.Equal(3, await db.SecurityEvents.CountAsync());
    }
}
