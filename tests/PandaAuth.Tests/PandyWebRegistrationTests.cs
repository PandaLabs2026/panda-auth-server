using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PandyWebRegistrationTests
{
    private const string Command = "--register-pandy-web-t0000-only";
    private const string Issuer = "https://t0000-auth.pandacloud.cc/";
    private const string AppOrigin = "https://t0000-pandy.pandacloud.cc/app/";
    private static readonly string FixtureSecret = new('x', 40);

    [Fact]
    public async Task Rejects_extra_arguments_wrong_issuer_and_unapproved_production_database()
    {
        using var output = new StringWriter();
        var configuration = Settings("Host=localhost;Database=wrong;Username=fixture;Password=pandy-test-sentinel");
        Assert.True(PandyWebRegistrationCommand.IsRequested([Command, "--migrate"]));
        Assert.Equal(2, await PandyWebRegistrationCommand.RunAsync([Command, "--migrate"],
            configuration, Environment(Environments.Production), output));
        Assert.Contains("command_invalid", output.ToString());
        Assert.Equal(2, await PandyWebRegistrationCommand.RunAsync([Command],
            configuration, Environment(Environments.Production), output));
        Assert.Contains("pandy_web_registration_provider_invalid", output.ToString());
        configuration["Auth:Issuer"] = "https://wrong.fixture.invalid/";
        Assert.Equal(2, await PandyWebRegistrationCommand.RunAsync([Command],
            configuration, Environment(Environments.Production), output));
        Assert.Contains("pandy_web_registration_closed", output.ToString());
        Assert.DoesNotContain("pandy-test-sentinel", output.ToString());
    }

    [PostgresFact]
    public async Task Creates_only_pandy_web_and_rejects_credential_drift()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var old = await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AsstWeb,
            ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = new string('a', 40),
        });

        var configuration = Settings(db.Database.GetConnectionString()!);
        using var output = new StringWriter();
        for (var attempt = 0; attempt < 2; attempt++)
            Assert.Equal(0, await PandyWebRegistrationCommand.RunAsync([Command],
                configuration, Environment(Environments.Development), output));

        var added = await applications.FindByClientIdAsync(FirstPartyClients.PandyWeb);
        Assert.NotNull(added);
        Assert.Equal(new[] { AppOrigin + "callback/login/pandaauth" }, (await applications.GetRedirectUrisAsync(added)).ToArray());
        Assert.Equal(new[] { AppOrigin + "callback/logout/pandaauth" }, (await applications.GetPostLogoutRedirectUrisAsync(added)).ToArray());
        var permissions = await applications.GetPermissionsAsync(added);
        Assert.Contains(OpenIddictConstants.Permissions.Prefixes.Audience + FirstPartyClients.AsstServer, permissions);
        Assert.Contains(OpenIddictConstants.Permissions.Prefixes.Audience + FirstPartyClients.PandyServer, permissions);
        Assert.DoesNotContain(OpenIddictConstants.Permissions.Endpoints.Introspection, permissions);
        Assert.DoesNotContain(OpenIddictConstants.Permissions.Scopes.Roles, permissions);
        Assert.True(await applications.ValidateClientSecretAsync(old, new string('a', 40)));
        Assert.Null(await applications.FindByClientIdAsync(FirstPartyClients.PandyAdmin));

        configuration["Auth:PandyWebRegistration:ClientSecret"] = new string('z', 40);
        Assert.Equal(2, await PandyWebRegistrationCommand.RunAsync([Command],
            configuration, Environment(Environments.Development), output));
        Assert.Contains("pandy_web_registration_conflict", output.ToString());
        Assert.DoesNotContain(FixtureSecret, output.ToString());
    }

    private static IHostEnvironment Environment(string name) => new HostApplicationBuilder(new HostApplicationBuilderSettings
        { EnvironmentName = name, DisableDefaults = true }).Environment;

    private static IConfiguration Settings(string connection) => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = Issuer,
            ["ConnectionStrings:Migration"] = connection,
            ["Auth:PandyWebRegistration:Enabled"] = "true",
            ["Auth:PandyWebRegistration:ClientSecret"] = FixtureSecret,
        }).Build();
}
