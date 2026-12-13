using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;

namespace PandaAuth.Tests;

// Use only for reads and writes against migrations that predate account audiences.
internal static class HistoricalAccountSchema
{
    internal static PandaAuthDbContext Open(PandaAuthDbContext current) => new(
        new DbContextOptionsBuilder<PandaAuthDbContext>()
            .UseNpgsql(current.Database.GetConnectionString())
            .ReplaceService<IModelCustomizer, BeforeAudienceModelCustomizer>()
            .Options);

    internal sealed class BeforeAudienceModelCustomizer(ModelCustomizerDependencies dependencies)
        : ModelCustomizer(dependencies)
    {
        public override void Customize(ModelBuilder modelBuilder, DbContext context)
        {
            base.Customize(modelBuilder, context);
            modelBuilder.UseOpenIddict();
            modelBuilder.Entity<PandaUser>()
                .Ignore(user => user.Audience)
                .Ignore(user => user.PlatformAccessVersion)
                .Ignore(user => user.EmailActivationPending);
        }
    }
}
