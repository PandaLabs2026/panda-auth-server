using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AccountIdentityCallbackRegistrationTests
{
    [PostgresFact]
    public async Task ExactCallbackSurvivesSeedAndCanBeRemovedWithoutChangingLegacyClient()
    {
        const string issuer = "https://auth.pandacloud.cc/";
        const string login = issuer + "admin/callback/login/pandaauth";
        const string logout = issuer + "admin/callback/logout/pandaauth";
        const string newLogin = "https://account.pandacloud.cc/admin/identity/callback/login/pandaauth";
        const string secret = "synthetic-admin-callback-test-only";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: new Dictionary<string, string>
        {
            ["Auth:Issuer"] = issuer,
            ["Auth:Seed:Enabled"] = "false",
            ["Auth:Seed:AdminWeb:Enabled"] = "true",
            ["Auth:Seed:AdminWeb:RedirectUris:0"] = login,
            ["Auth:Seed:AdminWeb:PostLogoutRedirectUris:0"] = logout,
            ["Auth:Seed:AdminWeb:ClientSecret"] = secret,
            ["Auth:Seed:Me:Enabled"] = "false",
        });
        using var scope = fixture.Host.Services.CreateScope();
        var services = scope.ServiceProvider;
        services.GetRequiredService<IOptions<AuthOptions>>().Value.Seed.Enabled = true;
        await DbSeeder.SeedAsync(services);

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://t0000-auth.pandacloud.cc/",
            ["Auth:Seed:Enabled"] = "false",
            ["Auth:AccountIdentityCallbackRegistration:Enabled"] = "true",
            ["Auth:AccountIdentityCallbackRegistration:Database"] = new NpgsqlConnectionStringBuilder(fixture.ConnectionString).Database,
            ["ConnectionStrings:Migration"] = fixture.ConnectionString,
        }).Build();
        var environment = new HostApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = Environments.Development,
            DisableDefaults = true,
        }).Environment;
        using var output = new StringWriter();
        var before = await ReadClient();
        Assert.Equal(2, await Run(AccountIdentityCallbackRegistrationCommand.AddArgument));
        configuration["Auth:Issuer"] = issuer;
        Assert.True(await Run(AccountIdentityCallbackRegistrationCommand.AddArgument) == 0, output.ToString());
        var added = await ReadClient();
        Assert.True(await Run(AccountIdentityCallbackRegistrationCommand.AddArgument) == 0, output.ToString());
        Assert.Equal(added.ConcurrencyToken, (await ReadClient()).ConcurrencyToken);

        // Reconcile the same legacy-only seed configuration using a fresh service scope.
        using (var seed = fixture.Host.Services.CreateScope())
            await DbSeeder.SeedAsync(seed.ServiceProvider);
        var seeded = await ReadClient();
        Assert.Equal(new[] { login, newLogin }.Order(), ReadUris(seeded.RedirectUris).Order());
        Assert.Equal(new[] { logout }, ReadUris(seeded.PostLogoutRedirectUris));
        Assert.Equal(before.ClientSecret, seeded.ClientSecret);
        Assert.Equal(before.Permissions, seeded.Permissions);
        Assert.Equal(before.Requirements, seeded.Requirements);

        Assert.True(await Run(AccountIdentityCallbackRegistrationCommand.RemoveArgument) == 0, output.ToString());
        var restored = await ReadClient();
        Assert.Equal(new[] { login }, ReadUris(restored.RedirectUris));
        Assert.Equal(before.PostLogoutRedirectUris, restored.PostLogoutRedirectUris);
        Assert.Equal(before.ClientSecret, restored.ClientSecret);
        Assert.True(await Run(AccountIdentityCallbackRegistrationCommand.RemoveArgument) == 0, output.ToString());
        Assert.Equal(restored.ConcurrencyToken, (await ReadClient()).ConcurrencyToken);
        Assert.DoesNotContain(secret, output.ToString());
        Assert.DoesNotContain(fixture.ConnectionString, output.ToString());

        await using var db = fixture.Context();
        var actions = await db.AdminAuditLogs.AsNoTracking()
            .Where(row => row.ActorUserId == "account-identity-callback-registration")
            .Select(row => row.Action).OrderBy(action => action).ToArrayAsync();
        Assert.Equal(new[] { "client.callback.add", "client.callback.remove" }, actions);

        Task<int> Run(string argument) =>
            AccountIdentityCallbackRegistrationCommand.RunAsync([argument], configuration, environment, output);

        async Task<OpenIddictEntityFrameworkCoreApplication> ReadClient()
        {
            await using var db = fixture.Context();
            return await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking()
                .SingleAsync(client => client.ClientId == PandaAuthAdminApi.ClientId);
        }
    }

    private static string[] ReadUris(string? uris) =>
        System.Text.Json.JsonSerializer.Deserialize<string[]>(uris!)!;
}
