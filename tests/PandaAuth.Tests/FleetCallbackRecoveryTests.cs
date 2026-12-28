using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Shared;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;

namespace PandaAuth.Tests;

public sealed class FleetCallbackRecoveryTests
{
    [PostgresFact]
    public async Task ExistingFleetClientCanRoundTripBothCallbackSetsWithoutChangingGrantsOrSecret()
    {
        string[] cloudLogin = ["https://fleet.pandacloud.cc/callback/pandaauth"];
        string[] cloudLogout = ["https://fleet.pandacloud.cc/callback/logout/pandaauth"];
        string[] legacyLogin = ["https://fleet.appliket.com/admin/callback/pandaauth",
            "https://fleet.pandacloud.cc/admin/callback/pandaauth"];
        string[] legacyLogout = ["https://fleet.appliket.com/admin/callback/logout/pandaauth",
            "https://fleet.pandacloud.cc/admin/callback/logout/pandaauth"];

        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["Auth:Seed:Enabled"] = "false",
            ["Auth:Seed:AdminWeb:Enabled"] = "false",
            ["Auth:Seed:Me:Enabled"] = "false",
            ["Auth:Seed:FleetAdminWeb:Enabled"] = "true",
            ["Auth:Seed:FleetAdminWeb:ClientSecret"] = "synthetic-fleet-callback-fixture",
            ["Auth:Seed:FleetAdminWeb:RedirectUris:0"] = cloudLogin[0],
            ["Auth:Seed:FleetAdminWeb:PostLogoutRedirectUris:0"] = cloudLogout[0],
        });

        await SeedAndRead(cloudLogin, cloudLogout);
        // Model a grant registered after the Fleet client was originally seeded.
        using (var scope = fixture.Host.Services.CreateScope())
        {
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var client = (await apps.FindByClientIdAsync(FirstPartyClients.FleetAdminWeb))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, client);
            Assert.True(descriptor.Permissions.Add(OpenIddictConstants.Permissions.Prefixes.Scope + CloudControlScopes.HealthCheck));
            await apps.PopulateAsync(client, descriptor);
            await apps.UpdateAsync(client);
        }
        var original = await ReadClient();
        Assert.False(string.IsNullOrEmpty(original.ClientSecret));
        Assert.False(string.IsNullOrEmpty(original.Permissions));
        foreach (var (login, logout) in new[] { (legacyLogin, legacyLogout), (legacyLogin, legacyLogout),
                     (cloudLogin, cloudLogout) })
        {
            var client = await SeedAndRead(login, logout);
            Assert.Equal(original.Id, client.Id);
            Assert.Equal(original.ClientType, client.ClientType);
            Assert.Equal(original.ClientSecret, client.ClientSecret);
            Assert.Equal(original.Permissions, client.Permissions);
            Assert.Equal(original.Requirements, client.Requirements);
            Assert.Equal(original.Settings, client.Settings);
        }

        async Task<OpenIddictEntityFrameworkCoreApplication> SeedAndRead(string[] login, string[] logout)
        {
            using var scope = fixture.Host.Services.CreateScope();
            var seed = scope.ServiceProvider.GetRequiredService<IOptions<AuthOptions>>().Value.Seed;
            seed.Enabled = true;
            seed.FleetAdminWeb.RedirectUris = login;
            seed.FleetAdminWeb.PostLogoutRedirectUris = logout;
            await DbSeeder.SeedAsync(scope.ServiceProvider);
            var client = await ReadClient();
            Assert.Equal(login.Order(), JsonSerializer.Deserialize<string[]>(client.RedirectUris!)!.Order());
            Assert.Equal(logout.Order(), JsonSerializer.Deserialize<string[]>(client.PostLogoutRedirectUris!)!.Order());
            return client;
        }

        async Task<OpenIddictEntityFrameworkCoreApplication> ReadClient()
        {
            await using var db = fixture.Context();
            return await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking()
                .SingleAsync(row => row.ClientId == FirstPartyClients.FleetAdminWeb);
        }
    }
}
