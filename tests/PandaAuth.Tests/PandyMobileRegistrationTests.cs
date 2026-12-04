using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class PandyMobileRegistrationTests
{
    private const string Command = "--register-pandy-mobile-t0000-only";
    private const string Callback = "cn.pandalabs.pandy://callback";

    [Theory]
    [InlineData("invalid-command", "true", "https://t0000-auth.pandacloud.cc/", "command_invalid")]
    [InlineData(Command, "false", "https://t0000-auth.pandacloud.cc/", "pandy_mobile_registration_closed")]
    [InlineData(Command, "true", "https://other.example/", "pandy_mobile_registration_closed")]
    [InlineData(Command, "true", "https://t0000-auth.pandacloud.cc/", "pandy_mobile_registration_provider_invalid")]
    public async Task RefusesBeforeConnecting(string argument, string enabled, string issuer, string code)
    {
        Assert.True(PandyMobileRegistrationCommand.IsRequested([Command, "--migrate"]));
        Assert.False(PandyMobileRegistrationCommand.IsRequested(["--register-pandy-web-t0000-only"]));
        using var host = new HostBuilder().UseEnvironment(Environments.Production).Build();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:PandyMobileRegistration:Enabled"] = enabled,
            ["Auth:Issuer"] = issuer,
            ["ConnectionStrings:Migration"] = "Host=127.0.0.1;Database=wrong_target;Username=fixture;Password=fixture-only",
        }).Build();
        using var output = new StringWriter();
        var args = argument == Command ? new[] { argument } : new[] { Command, "--migrate" };
        Assert.Equal(2, await PandyMobileRegistrationCommand.RunAsync(args, configuration,
            host.Services.GetRequiredService<IHostEnvironment>(), output));
        Assert.Contains(code, output.ToString());
        Assert.DoesNotContain("fixture-only", output.ToString());
    }

    [Fact]
    public async Task CreatesOnlyTheFixedPublicClientAndMatchesItOnRetry()
    {
        await using var provider = TestServices();
        await using var scope = provider.CreateAsyncScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var legacy = await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AsstMobile,
            ClientType = ClientTypes.Public,
            RedirectUris = { new Uri("cn.pandalabs.pandaassistant://callback") },
        });
        var legacyId = await apps.GetIdAsync(legacy);

        Assert.True(await PandyMobileRegistrationCommand.CreateOrMatchAsync(apps));
        var app = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync("pandy-mobile"));
        Assert.Equal(ApplicationTypes.Native, await apps.GetApplicationTypeAsync(app));
        Assert.Equal(ClientTypes.Public, await apps.GetClientTypeAsync(app));
        Assert.Equal(Callback, Assert.Single(await apps.GetRedirectUrisAsync(app)));
        Assert.Empty(await apps.GetPostLogoutRedirectUrisAsync(app));
        Assert.Equal(Requirements.Features.ProofKeyForCodeExchange, Assert.Single(await apps.GetRequirementsAsync(app)));
        Assert.True(await apps.HasPermissionAsync(app, Permissions.GrantTypes.AuthorizationCode));
        Assert.True(await apps.HasPermissionAsync(app, Permissions.GrantTypes.RefreshToken));

        Assert.True(await PandyMobileRegistrationCommand.CreateOrMatchAsync(apps));
        Assert.Equal(2L, await apps.CountAsync());
        Assert.Equal(legacyId, await apps.GetIdAsync((await apps.FindByClientIdAsync(FirstPartyClients.AsstMobile))!));
        Assert.Equal("cn.pandalabs.pandaassistant://callback", Assert.Single(await apps.GetRedirectUrisAsync(legacy)));
    }

    [Fact]
    public async Task RefusesExistingClientWithDifferentCallbackWithoutUpdatingIt()
    {
        await using var provider = TestServices();
        await using var scope = provider.CreateAsyncScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        Assert.True(await PandyMobileRegistrationCommand.CreateOrMatchAsync(apps));
        var app = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync("pandy-mobile"));
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        var other = Callback + "/other";
        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.Add(new Uri(other));
        await apps.UpdateAsync(app, descriptor);

        Assert.False(await PandyMobileRegistrationCommand.CreateOrMatchAsync(apps));
        Assert.Equal(other, Assert.Single(await apps.GetRedirectUrisAsync((await apps.FindByClientIdAsync("pandy-mobile"))!)));
    }

    private static ServiceProvider TestServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<PandaAuthDbContext>(options =>
            options.UseInMemoryDatabase(Guid.NewGuid().ToString("N")).UseOpenIddict());
        services.AddOpenIddict().AddCore(core => core.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>());
        return services.BuildServiceProvider();
    }
}
