using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class SsoSessionApiTests
{
    [Fact]
    public async Task DedicatedClients_ShareLoginRevocation_ButLegacyClientPartitionsRemainIsolated()
    {
        await using var db = Database();
        var controller = Controller(db, PandaAuthSessionApi.AdminClientId);
        const string sid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        Assert.IsType<NoContentResult>(await controller.RevokeSso(new(sid), default));
        controller.HttpContext.User = Principal(PandaAuthSessionApi.MeClientId);
        var result = Assert.IsType<OkObjectResult>((await controller.CheckSso(new(sid), default)).Result);
        Assert.True(Assert.IsType<SessionStateCheckResponse>(result.Value).Revoked);
        var local = Assert.IsType<OkObjectResult>((await controller.Check(new(sid), default)).Result);
        Assert.False(Assert.IsType<SessionStateCheckResponse>(local.Value).Revoked);
    }
    [Fact]
    public async Task DefaultOff_BlocksNewSharedWrites_ButStillReadsExistingRevocations()
    {
        await using var db = Database();
        var revocations = new SessionRevocationService(db, TimeProvider.System);
        const string oldSid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", newSid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        await revocations.RevokeAsync(PandaAuthSessionApi.SsoPartition, oldSid, default);
        var controller = new SessionStateController(revocations)
        { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { User = Principal(PandaAuthSessionApi.AdminClientId) } } };
        Assert.Equal(503, Assert.IsType<StatusCodeResult>(await controller.RevokeSso(new(newSid), default)).StatusCode);
        Assert.False(await revocations.IsRevokedAsync(PandaAuthSessionApi.SsoPartition, newSid, default));
        var result = Assert.IsType<OkObjectResult>((await controller.CheckSso(new(oldSid), default)).Result);
        Assert.True(Assert.IsType<SessionStateCheckResponse>(result.Value).Revoked);
        Assert.IsType<NoContentResult>(await controller.Revoke(new(newSid), default));
    }
    [Theory]
    [InlineData("fleet-api", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)]
    [InlineData("sso-session", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)]
    [InlineData("panda-account-session-api", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)]
    [InlineData("admin-session-api", "not-a-session-id", false)]
    [InlineData("me-session-api", "", false)]
    public async Task UnauthorizedClientsAndMalformedIds_AreRejected(string client, string sid, bool forbidden)
    {
        await using var db = Database();
        var result = await Controller(db, client).RevokeSso(new(sid), default);
        if (forbidden) Assert.IsType<ForbidResult>(result); else Assert.IsType<BadRequestResult>(result);
        Assert.Empty(db.SessionRevocations);
    }
    [Fact]
    public async Task StandaloneAccountCanRevokeOnlyWithUnifiedSsoAndSharedLogoutEnabled()
    {
        await using var db = Database();
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config[LoginSessionService.AccountSsoKey] = "true";
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        var controller = new SessionStateController(new(db, TimeProvider.System), config)
        { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { User = Principal("panda-account-session-api") } } };
        var sid = Guid.NewGuid().ToString("N");
        Assert.Equal(503, Assert.IsType<StatusCodeResult>(await controller.RevokeSso(new(sid), default)).StatusCode);
        config[PandaAuthSessionApi.SharedLogoutEnabled] = "true";
        controller.HttpContext.User = Principal(PandaAuthSessionApi.PublicMeClientId);
        Assert.IsType<ForbidResult>(await controller.RevokeSso(new(sid), default));
        Assert.Empty(db.SessionRevocations);
        controller.HttpContext.User = Principal("panda-account-session-api");
        Assert.IsType<NoContentResult>(await controller.RevokeSso(new(sid), default));
        var admin = Controller(db, PandaAuthSessionApi.AdminClientId);
        var result = Assert.IsType<OkObjectResult>((await admin.CheckSso(new(sid), default)).Result);
        Assert.True(Assert.IsType<SessionStateCheckResponse>(result.Value).Revoked);
    }

    [Fact]
    public async Task DirectoryRequiresActiveOwnerAndScopedSelection()
    {
        await using var db = Database();
        await ExerciseDirectory(db);
    }

    [Theory]
    [InlineData("Windows NT 10 Chrome/1 Edg/2", SessionSystem.Windows, SessionBrowser.Edge)]
    [InlineData("Linux Android Firefox/1", SessionSystem.Android, SessionBrowser.Firefox)]
    [InlineData("iPhone Version/1 Safari/2", SessionSystem.IOS, SessionBrowser.Safari)]
    [InlineData("unknown", null, null)]
    public void CategoriesAreCoarse(string agent, SessionSystem? system, SessionBrowser? browser)
    {
        Assert.Equal((system, browser), BrowserCategories.Read(agent));
        Assert.Equal((null, (SessionBrowser?)null), BrowserCategories.Read(agent + new string('x', 1025)));
    }

    [PostgresFact]
    public async Task CleanupRemovesExpiredDeviceDetailsInBatchesAndKeepsLiveSession()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var owner = new PandaUser();
        db.Users.Add(owner);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        AccountBrowserSession Session(int minutes) => new()
        {
            UserId = owner.Id, SecurityVersion = AccountSecurityVersion.From(owner),
            SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, Guid.NewGuid().ToString("N")),
            ExpiresAt = now.AddMinutes(minutes), FirstSignedInAt = now.AddDays(-1),
            LastValidatedAt = now.AddHours(-12), SystemCategory = SessionSystem.Android,
            BrowserCategory = SessionBrowser.Firefox,
        };
        var live = Session(60);
        db.AccountBrowserSessions.Add(live);
        db.AccountBrowserSessions.AddRange(Enumerable.Range(-500, 501).Select(Session));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        // Each start runs one real cleanup pass before the hourly wait.
        async Task RunPass(int remaining)
        {
            using var worker = ActivatorUtilities.CreateInstance<SessionRevocationCleanupService>(fixture.Services);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await worker.StartAsync(default);
            try
            {
                while (await db.AccountBrowserSessions.CountAsync(timeout.Token) > remaining)
                    await Task.Delay(50, timeout.Token);
            }
            finally { await worker.StopAsync(default); }
            Assert.Equal(remaining, await db.AccountBrowserSessions.CountAsync());
        }
        await RunPass(2);
        Assert.True(await db.AccountBrowserSessions.AnyAsync(s => s.ExpiresAt == now));
        await RunPass(1);
        var saved = await db.AccountBrowserSessions.SingleAsync();
        Assert.Equal(live.SessionIdHash, saved.SessionIdHash);
        Assert.Equal(live.FirstSignedInAt, saved.FirstSignedInAt);
        Assert.Equal(live.LastValidatedAt, saved.LastValidatedAt);
        Assert.Equal(live.SystemCategory, saved.SystemCategory);
        Assert.Equal(live.BrowserCategory, saved.BrowserCategory);
    }

    [PostgresFact]
    public async Task SessionDetailsRespectOwnerAndSurviveRollbackAsUnknown()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var owner = new PandaUser();
        db.Users.Add(owner);
        await db.SaveChangesAsync();
        var service = new SessionRevocationService(db, TimeProvider.System);
        var first = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 600);
        var sid = Guid.NewGuid().ToString("N");
        var row = new AccountBrowserSession
        {
            UserId = owner.Id, SecurityVersion = AccountSecurityVersion.From(owner),
            SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition, sid),
            ExpiresAt = first.AddHours(1), FirstSignedInAt = first, LastValidatedAt = first,
            SystemCategory = SessionSystem.Windows, BrowserCategory = SessionBrowser.Edge,
        };
        await service.RecordAsync(row, default);
        Task<AccountBrowserSession> Read() => db.AccountBrowserSessions.AsNoTracking()
            .SingleAsync(x => x.SessionIdHash == row.SessionIdHash);
        await service.RecordValidationAsync(sid, "other", default);
        Assert.Equal(first, (await Read()).LastValidatedAt);
        await service.RecordValidationAsync(sid, owner.Id, default);
        Assert.True((await Read()).LastValidatedAt > first);
        await service.RecordAsync(new AccountBrowserSession
        {
            UserId = owner.Id, SecurityVersion = row.SecurityVersion, SessionIdHash = row.SessionIdHash,
            ExpiresAt = row.ExpiresAt, FirstSignedInAt = first.AddMinutes(1), LastValidatedAt = first,
            SystemCategory = SessionSystem.Linux,
        }, default);
        Assert.Equal(first, (await Read()).FirstSignedInAt);
        Assert.Equal(SessionSystem.Windows, (await Read()).SystemCategory);

        await db.GetService<IMigrator>().MigrateAsync("20261220145911_RecordSessionMfaEvent");
        await db.Database.MigrateAsync();
        await service.RecordAsync(row, default);
        await service.RecordValidationAsync(sid, owner.Id, default);
        var legacy = await Read();
        Assert.Null(legacy.FirstSignedInAt);
        Assert.Null(legacy.LastValidatedAt);
        Assert.Null(legacy.SystemCategory);
        Assert.Null(legacy.BrowserCategory);
    }

    [PostgresFact]
    public async Task DirectoryFiltersAndRevokesOnPostgres()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        await ExerciseDirectory(scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>());
    }

    private static async Task ExerciseDirectory(PandaAuthDbContext db)
    {
        var owner = new PandaUser();
        var foreign = new PandaUser();
        db.Users.AddRange(owner, foreign);
        const string partition = PandaAuthSessionApi.SsoPartition;
        string Add(PandaUser user, int hours = 1, long? platform = null, string? version = null)
        {
            var id = Guid.NewGuid().ToString("N");
            db.AccountBrowserSessions.Add(new AccountBrowserSession
            {
                UserId = user.Id, SessionIdHash = SessionRevocationService.HashSessionId(partition, id),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(hours), PlatformVersion = platform,
                SecurityVersion = version ?? AccountSecurityVersion.From(user),
            });
            return id;
        }
        var current = Add(owner);
        var other = Add(owner, 3);
        var remaining = Add(owner, 2);
        var last = Add(owner);
        var outsider = Add(foreign);
        Add(owner, -1);
        Add(owner, platform: 0);
        Add(owner, version: new string('0', 64));
        await db.SaveChangesAsync();
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        var service = new SessionRevocationService(db, TimeProvider.System);
        var controller = new SessionStateController(service, config)
        { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() } };
        var list = new BrowserSessionListRequest(owner.Id, current);
        Task<IActionResult> Revoke(string target) => controller.RevokeOthers(new(owner.Id, current, target), default);
        config[LoginSessionService.AccountSsoKey] = "true";
        config[AccountAdmission.UnifiedConfigurationKey] = "true";
        controller.HttpContext.User = Principal("panda-account-session-api");
        Assert.IsType<ForbidResult>(await Revoke("others"));
        config[PandaAuthSessionApi.SharedLogoutEnabled] = "true";
        controller.HttpContext.User = Principal(PandaAuthSessionApi.AdminClientId);
        Assert.IsType<ForbidResult>(await controller.ListSessions(list, default));
        Assert.IsType<ForbidResult>(await Revoke("others"));
        controller.HttpContext.User = Principal("panda-account-session-api");
        Assert.IsType<ForbidResult>(await controller.ListSessions(new(owner.Id, outsider), default));
        Assert.IsType<ForbidResult>(await controller.RevokeOthers(new(foreign.Id, current, "others"), default));
        var result = Assert.IsType<OkObjectResult>(await controller.ListSessions(list, default));
        Assert.Equal("no-store", controller.Response.Headers.CacheControl.ToString());
        var entries = Assert.IsType<BrowserSessionEntry[]>(result.Value);
        Assert.Equal(4, entries.Length);
        Assert.All(entries, entry => Assert.Null(entry.Details));
        Assert.True(entries[0].Current);
        Assert.NotEqual(SessionRevocationService.HashSessionId(partition, other), entries[1].Selector);
        Assert.IsType<NotFoundResult>(await Revoke(entries[0].Selector));
        Assert.IsType<NotFoundResult>(await controller.RevokeOthers(new(owner.Id, remaining, entries[1].Selector), default));
        Assert.IsType<BadRequestResult>(await Revoke(""));
        Assert.IsType<NoContentResult>(await Revoke(entries[1].Selector));
        Assert.IsType<NotFoundResult>(await Revoke(entries[1].Selector));
        Assert.True(await service.IsRevokedAsync(partition, other, default));
        Assert.False(await service.IsRevokedAsync(partition, remaining, default));
        Assert.IsType<ForbidResult>(await Revoke("others"));
        var confirmed = entries.Skip(2).Select(entry => entry.Selector).ToArray();
        Task<bool> Bulk(params string[] selectors) =>
            service.RevokeConfirmedOthersAsync(owner.Id, current, selectors, default);
        Assert.False(await Bulk());
        Assert.False(await Bulk(entries[1].Selector, confirmed[1]));
        Assert.False(await Bulk(confirmed[0], confirmed[0]));
        Assert.False(await Bulk(confirmed[0], entries[0].Selector));
        Assert.False(await service.RevokeConfirmedOthersAsync(owner.Id, outsider, confirmed, default));
        var late = Add(owner);
        await db.SaveChangesAsync();
        Assert.False(await Bulk(confirmed));
        foreach (var id in new[] { remaining, last, late })
            Assert.False(await service.IsRevokedAsync(partition, id, default));
        await service.RevokeAsync(partition, late, default);
        Assert.True(await Bulk(confirmed[1], confirmed[0]));
        Assert.False(await Bulk(confirmed));
        Assert.True(await service.IsRevokedAsync(partition, remaining, default));
        Assert.True(await service.IsRevokedAsync(partition, last, default));
        Assert.False(await service.IsRevokedAsync(partition, current, default));
        Assert.False(await service.IsRevokedAsync(partition, outsider, default));
        Assert.IsType<ForbidResult>(await controller.ListSessions(new(owner.Id, other), default));
        owner.SecurityStamp = Guid.NewGuid().ToString();
        await db.SaveChangesAsync();
        Assert.IsType<ForbidResult>(await Revoke("others"));
    }

    private static PandaAuthDbContext Database() => new(new DbContextOptionsBuilder<PandaAuthDbContext>()
        .UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
    private static ClaimsPrincipal Principal(string client) => new(new ClaimsIdentity([new Claim("client_id", client)], "verified"));
    private static SessionStateController Controller(PandaAuthDbContext db, string client) => new(new(db, TimeProvider.System), new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { [PandaAuthSessionApi.SharedLogoutEnabled] = "true" }).Build())
    { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { User = Principal(client) } } };
}
