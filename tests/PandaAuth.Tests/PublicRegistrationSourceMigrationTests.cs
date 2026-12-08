using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationSourceMigrationTests
{
    [PostgresFact]
    public async Task Upgrading_keeps_the_historical_email_subject_and_channel()
    {
        const string before = "20261202161740_AddTenantApplicationAdminOperations";
        const string subject = "historical-email-subject";
        const string address = "pre-upgrade@example.test";
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync(before);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO public.panda_users
                ("Id", "UserName", "Email", "EmailConfirmed", "RegisterChannel", "Status", "TwoFactorEnabled",
                 "LockoutEnabled", "AccessFailedCount", "CreatedAt", "UpdatedAt")
            VALUES
                ({subject}, {address}, {address}, TRUE, {(int)RegisterChannel.Email}, {(int)UserStatus.Active},
                 FALSE, TRUE, 0, now(), now())
            """);

        await db.Database.MigrateAsync();
        await db.Database.MigrateAsync();
        var user = await db.Users.AsNoTracking().SingleAsync(record => record.Id == subject);
        Assert.Equal(address, user.Email);
        Assert.Equal(RegisterChannel.Email, user.RegisterChannel);
        Assert.True(user.EmailConfirmed);
        Assert.False(user.IsPublicSelfRegistered);
    }
}
