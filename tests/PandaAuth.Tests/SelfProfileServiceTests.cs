using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SelfProfileServiceTests
{
    [Theory]
    [InlineData("Asia/Shanghai")]
    [InlineData("America/New_York")]
    [InlineData("UTC")]
    [InlineData(null)]
    public void Time_zone_accepts_region_utc_or_explicit_device_default(string? zone)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(new ProfileTimeZoneDto(zone));
        Assert.Equal(zone, SelfProfileInput.ParseTimeZone(json));
    }

    [Theory]
    [InlineData("{}", 400)]
    [InlineData("null", 400)]
    [InlineData("{\"timeZone\":123}", 400)]
    [InlineData("{\"timeZone\":null,\"userId\":\"other\"}", 400)]
    [InlineData("{\"timeZone\":null,\"timeZone\":\"UTC\"}", 400)]
    [InlineData("{\"timeZone\":\"\"}", 422)]
    [InlineData("{\"timeZone\":\"PST\"}", 422)]
    [InlineData("{\"timeZone\":\"+08:00\"}", 422)]
    [InlineData("{\"timeZone\":\"Eastern Standard Time\"}", 422)]
    [InlineData("{\"timeZone\":\"Invalid/Region\"}", 422)]
    [InlineData("{\"timeZone\":\"../UTC\"}", 422)]
    public void Time_zone_rejects_ambiguous_or_unsupported_input(string json, int status)
    {
        Assert.Equal(status, Assert.Throws<ProfileInputException>(() => SelfProfileInput.ParseTimeZone(json)).StatusCode);
    }

    [PostgresFact]
    public async Task Time_zone_is_private_and_independent_of_language_and_profile()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var first = fixture.Services.CreateAsyncScope();
        var db = first.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Public };
        var other = new PandaUser { Audience = AccountAudience.Public };
        var platform = new PandaUser { Audience = AccountAudience.Platform };
        db.Users.AddRange(user, other, platform);
        await db.SaveChangesAsync();
        var service = Service(db);
        Assert.Null(await service.ReadTimeZoneAsync(user.Id, default));
        await service.WriteTimeZoneAsync(user.Id, "Asia/Shanghai", default);
        Assert.Null(await service.ReadLanguageAsync(user.Id, default));
        await using var second = fixture.Services.CreateAsyncScope();
        var another = Service(second.ServiceProvider.GetRequiredService<PandaAuthDbContext>());
        Assert.Equal("Asia/Shanghai", await another.ReadTimeZoneAsync(user.Id, default));
        Assert.Null(await another.ReadTimeZoneAsync(other.Id, default));
        await another.WriteLanguageAsync(user.Id, "en", default);
        await another.WriteTimeZoneAsync(user.Id, "America/New_York", default);
        Assert.Equal("America/New_York", await service.ReadTimeZoneAsync(user.Id, default));
        await service.WriteTimeZoneAsync(user.Id, null, default);
        Assert.Null(await another.ReadTimeZoneAsync(user.Id, default));
        Assert.Equal("en", await another.ReadLanguageAsync(user.Id, default));
        Assert.Empty(await db.UserProfiles.ToListAsync());
        Assert.Equal(403, (await Assert.ThrowsAsync<ProfileOperationException>(
            () => service.WriteTimeZoneAsync(platform.Id, "UTC", default))).StatusCode);
        Assert.Equal(403, (await Assert.ThrowsAsync<ProfileOperationException>(
            () => service.ReadTimeZoneAsync(platform.Id, default))).StatusCode);
    }

    private static SelfProfileService Service(PandaAuthDbContext db)
        => new(db, new SecurityEventWriter(db, TimeProvider.System), TimeProvider.System);

    [PostgresFact]
    public async Task Language_is_private_and_does_not_change_existing_profile_revision()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var first = fixture.Services.CreateAsyncScope();
        var db = first.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Audience = AccountAudience.Public };
        var other = new PandaUser { Audience = AccountAudience.Public };
        var platform = new PandaUser { Audience = AccountAudience.Platform };
        db.Users.AddRange(user, other, platform);
        await db.SaveChangesAsync();
        var service = Service(db);
        Assert.Null(await service.ReadLanguageAsync(user.Id, default));
        Assert.Empty(await db.UserProfiles.ToListAsync());
        await service.WriteLanguageAsync(user.Id, "en", default);
        var profile = await service.ReadAsync(user.Id);
        Assert.Null(profile.DisplayName);
        Assert.Equal("\"0\"", profile.Revision);
        Assert.Empty(await db.UserProfiles.ToListAsync());

        await using var second = fixture.Services.CreateAsyncScope();
        var secondService = Service(second.ServiceProvider.GetRequiredService<PandaAuthDbContext>());
        Assert.Equal("en", await secondService.ReadLanguageAsync(user.Id, default));
        Assert.Null(await secondService.ReadLanguageAsync(other.Id, default));
        await secondService.WriteLanguageAsync(user.Id, "zh-CN", default);
        var saved = await service.PatchAsync(user.Id, profile.Revision,
            new ProfileTextPatch(true, "Name", false, null), "language-profile-test");
        Assert.Equal("Name", saved.DisplayName);
        Assert.Equal("zh-CN", await service.ReadLanguageAsync(user.Id, default));
        Assert.Equal(403, (await Assert.ThrowsAsync<ProfileOperationException>(
            () => service.WriteLanguageAsync(platform.Id, "en", default))).StatusCode);
    }

    [PostgresFact]
    public async Task Empty_read_does_not_create_a_profile_or_copy_login_claims()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "login@example.invalid" };
        db.Users.Add(user); await db.SaveChangesAsync();
        var service = Service(db);
        var dto = await service.ReadAsync(user.Id);
        Assert.Null(dto.DisplayName);
        Assert.Null(dto.Biography);
        Assert.Equal("\"0\"", dto.Revision);
        Assert.False(dto.HasAvatar);
        Assert.Equal(ProfileContactEmailState.None, dto.ContactEmail.State);
        await service.ReadAsync(user.Id);
        Assert.Empty(await db.UserProfiles.ToListAsync());
    }

    [PostgresFact]
    public async Task Patch_is_atomic_with_audit_and_stale_revision_cannot_overwrite()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "login@example.invalid" };
        db.Users.Add(user); await db.SaveChangesAsync();
        var service = Service(db);
        var dto = await service.PatchAsync(user.Id, "\"0\"",
            SelfProfileInput.ParsePatch("{\"displayName\":\"Private name\",\"biography\":\"Sensitive biography\"}"), "profile-test");
        Assert.True(SelfProfileInput.IsRevision(dto.Revision));
        Assert.NotEqual("\"0\"", dto.Revision);
        var conflict = await Assert.ThrowsAsync<ProfileOperationException>(() => service.PatchAsync(user.Id, "\"0\"",
            SelfProfileInput.ParsePatch("{\"displayName\":\"stale\"}"), "profile-test"));
        Assert.Equal(412, conflict.StatusCode);
        var saved = await service.ReadAsync(user.Id);
        Assert.Equal("Private name", saved.DisplayName);
        Assert.Equal("Sensitive biography", saved.Biography);
        var audit = Assert.Single(await db.SecurityEvents.Where(e => e.EventType == "profile.fields.updated").ToListAsync());
        Assert.DoesNotContain("Private name", audit.Metadata!);
        Assert.DoesNotContain("Sensitive biography", audit.Metadata!);
        Assert.Equal("login@example.invalid", (await db.Users.SingleAsync()).Email);
        var cleared = await service.PatchAsync(user.Id, dto.Revision,
            SelfProfileInput.ParsePatch("{\"biography\":null}"), "profile-test");
        Assert.Null(cleared.Biography);
        Assert.Equal("Private name", cleared.DisplayName);
    }

    [PostgresFact]
    public async Task Concurrent_first_writes_have_one_winner_and_one_precondition_failure()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        string id;
        await using (var seed = fixture.Services.CreateAsyncScope())
        {
            var db = seed.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var user = new PandaUser(); db.Users.Add(user); await db.SaveChangesAsync(); id = user.Id;
        }
        async Task<int> Write(string name)
        {
            await using var scope = fixture.Services.CreateAsyncScope();
            var service = Service(scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>());
            try
            {
                await service.PatchAsync(id, "\"0\"", SelfProfileInput.ParsePatch("{\"displayName\":\"" + name + "\"}"), "profile-race");
                return 200;
            }
            catch (ProfileOperationException e) { return e.StatusCode; }
        }
        var statuses = await Task.WhenAll(Write("first"), Write("second"));
        Assert.Equal(new[] {200, 412}, statuses.Order());
        await using var check = fixture.Services.CreateAsyncScope();
        Assert.Equal(1, await check.ServiceProvider.GetRequiredService<PandaAuthDbContext>().UserProfiles.CountAsync());
    }

    [PostgresFact]
    public async Task Frozen_accounts_cannot_read_or_write_private_profile()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Status = UserStatus.Frozen }; db.Users.Add(user); await db.SaveChangesAsync();
        var service = Service(db);
        Assert.Equal(403, (await Assert.ThrowsAsync<ProfileOperationException>(() => service.ReadAsync(user.Id))).StatusCode);
        Assert.Equal(403, (await Assert.ThrowsAsync<ProfileOperationException>(() => service.PatchAsync(user.Id, "\"0\"",
            SelfProfileInput.ParsePatch("{\"displayName\":\"rejected\"}"), "profile-test"))).StatusCode);
        Assert.Empty(await db.UserProfiles.ToListAsync());
    }
    [PostgresTheory]
    [InlineData(AccountAudience.Platform, 80, "🐼")]
    [InlineData(AccountAudience.Public, 40, "👩‍💻")]
    public async Task Unicode_names_roundtrip_without_truncation(AccountAudience audience, int length, string character)
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        string id;
        var name = string.Concat(Enumerable.Repeat(character, length));
        var biography = string.Concat(Enumerable.Repeat("🐼", 1000));
        await using (var scope = fixture.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var user = new PandaUser { Audience = audience };
            db.Users.Add(user); await db.SaveChangesAsync(); id = user.Id;
            var patch = SelfProfileInput.ParsePatch(System.Text.Json.JsonSerializer.Serialize(new { displayName = name, biography }));
            var first = await Service(db).PatchAsync(id, "\"0\"", patch, "unicode-profile");
            await Service(db).PatchAsync(id, first.Revision, patch, "unicode-profile");
        }
        await using var check = fixture.Services.CreateAsyncScope();
        var saved = await Service(check.ServiceProvider.GetRequiredService<PandaAuthDbContext>()).ReadAsync(id);
        Assert.Equal(name, saved.DisplayName);
        Assert.Equal(biography, saved.Biography);
    }

    [PostgresFact]
    public async Task Display_name_migration_preserves_existing_names_and_refuses_lossy_downgrade()
    {
        const string previous = "20261224001618_PublicAccountNumbers";
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync(previous);
        var user = new PandaUser { Audience = AccountAudience.Public };
        var original = new string('x', 80);
        db.Users.Add(user);
        db.UserProfiles.Add(SelfProfileService.NewNamedProfile(user.Id, original, DateTimeOffset.UtcNow));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        await migrator.MigrateAsync();
        var service = Service(db);
        var current = await service.ReadAsync(user.Id);
        Assert.Equal(original, current.DisplayName);
        await migrator.MigrateAsync(previous);
        Assert.Equal(original, (await service.ReadAsync(user.Id)).DisplayName);
        await migrator.MigrateAsync();

        var name = string.Concat(Enumerable.Repeat("👩‍💻", 40));
        await service.PatchAsync(user.Id, current.Revision,
            new ProfileTextPatch(true, name, false, null), "display-name-upgrade");
        var error = await Assert.ThrowsAsync<PostgresException>(() => migrator.MigrateAsync(previous));
        Assert.Equal(PostgresErrorCodes.StringDataRightTruncation, error.SqlState);
        Assert.Equal(name, (await service.ReadAsync(user.Id)).DisplayName);
    }
}
