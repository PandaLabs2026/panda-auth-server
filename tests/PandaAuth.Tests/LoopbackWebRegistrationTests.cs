using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Features.PortalClients;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Tests;

public sealed class LoopbackWebRegistrationTests
{
    private const string Command = "--register-t0000-loopback-web-only";
    private const string Id = "fixture-loopback-web";
    private const string Callback = "https://localhost:47129/oidc/callback";
    private static readonly string TestSecret = new('z', 48);
    private static IConfiguration Settings(string connection) => new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> {
            ["Auth:Issuer"] = "https://t0000-auth.pandacloud.cc/",
            ["Auth:LoopbackWebRegistration:Enabled"] = "true",
            ["Auth:LoopbackWebRegistration:ClientId"] = Id,
            ["Auth:LoopbackWebRegistration:DisplayName"] = "Fixture Workbench",
            ["Auth:LoopbackWebRegistration:RedirectUri"] = Callback,
            ["Auth:LoopbackWebRegistration:ClientSecret"] = TestSecret,
            ["ConnectionStrings:Migration"] = connection,
        }).Build();

    private static async Task<(int Code, string Result)> Run(IConfiguration config, string environment, params string[] args)
    {
        using var writer = new StringWriter();
        var host = new HostApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = environment, DisableDefaults = true });
        var code = await T0000WebRegistrationCommand.RunAsync(args, config, host.Environment, writer);
        var result = writer.ToString();
        Assert.DoesNotContain(TestSecret, result);
        Assert.DoesNotContain("Password=", result, StringComparison.OrdinalIgnoreCase);
        return (code, result);
    }

    [Theory]
    [InlineData("Auth:LoopbackWebRegistration:Enabled", "false", "registration_closed")]
    [InlineData("Auth:Issuer", "https://other.invalid/", "registration_closed")]
    [InlineData("Auth:LoopbackWebRegistration:ClientSecret", "", "registration_closed")]
    [InlineData("ConnectionStrings:Migration", "Host=pandalabs-postgres;Database=panda_auth_t0000;Username=panda_auth_t0000_runtime", "provider_invalid")]
    public async Task Refuses_before_connecting(string key, string value, string reason)
    {
        var config = Settings("Host=invalid;Database=unused");
        config[key] = value;
        var (code, receipt) = await Run(config, Environments.Production, Command);
        Assert.Equal(2, code);
        Assert.Contains(reason, receipt);
    }

    [Theory]
    [InlineData("ClientId", "admin-web")]
    [InlineData("ClientId", "spaces not allowed")]
    [InlineData("RedirectUri", "https://example.invalid:47129/oidc/callback")]
    [InlineData("RedirectUri", "http://localhost:47129/oidc/callback")]
    [InlineData("RedirectUri", "https://localhost:47129/oidc/callback#fragment")]
    [InlineData("RedirectUri", "https://localhost:47129/oidc/callback?redirect=extra")]
    [InlineData("RedirectUri", "https://localhost:47129/a/../oidc/callback")]
    [InlineData("RedirectUri", "https://user@localhost:47129/oidc/callback")]
    public async Task Rejects_invalid_profiles_before_connecting(string key, string value)
    {
        var config = Settings("Host=invalid;Database=unused");
        config["Auth:LoopbackWebRegistration:" + key] = value;
        var result = await Run(config, Environments.Production, Command);
        Assert.Equal(2, result.Code);
        Assert.Contains("profile_invalid", result.Result);
    }

    private const string HostedCommand = "--register-t0000-tenant-web-only";
    private const string HostedCallback = "https://t0000-fixture.pandacloud.cc/oidc/callback";

    private static IConfiguration HostedSettings(string connection, string callback) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:Issuer"] = "https://t0000-auth.pandacloud.cc/",
            ["Auth:TenantWebRegistration:Enabled"] = "true",
            ["Auth:TenantWebRegistration:ClientId"] = "fixture-hosted-web",
            ["Auth:TenantWebRegistration:DisplayName"] = "Hosted Fixture",
            ["Auth:TenantWebRegistration:RedirectUri"] = callback,
            ["Auth:TenantWebRegistration:ClientSecret"] = TestSecret,
            ["ConnectionStrings:Migration"] = connection,
        }).Build();

    [Theory]
    [InlineData("https://t0042-fixture.pandacloud.cc/oidc/callback")]
    [InlineData("https://t0000-fixture.pandacloud.cc.example.invalid/oidc/callback")]
    [InlineData("https://localhost:47129/oidc/callback")]
    [InlineData("http://t0000-fixture.pandacloud.cc/oidc/callback")]
    [InlineData("https://t0000-fixture.pandacloud.cc:443/oidc/callback")]
    [InlineData("https://t0000-fixture.pandacloud.cc/oidc/callback?return=elsewhere")]
    public async Task Hosted_command_rejects_other_tenants_and_noncanonical_callbacks(string callback)
    {
        var result = await Run(HostedSettings("Host=invalid;Database=unused", callback), Environments.Production, HostedCommand);
        Assert.Equal(2, result.Code);
        Assert.Contains("profile_invalid", result.Result);
    }

    [PostgresFact]
    public async Task Hosted_registration_is_exact_and_only_works_for_the_owning_tenant()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var config = HostedSettings(db.Database.GetConnectionString()!, HostedCallback);
        var created = await Run(config, Environments.Development, HostedCommand);
        Assert.Equal(0, created.Code);
        Assert.Contains("\"created\"", created.Result);
        Assert.Contains("\"matched\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var own = new TenantContext(TenantId.Parse("t0000"), TenantProduct.PandaAuth, null,
            "t0000-auth.pandacloud.cc", 1, TenantRouteState.Ready);
        var other = new TenantContext(TenantId.Parse("t0042"), TenantProduct.PandaAuth, null,
            "t0042-auth.pandacloud.cc", 1, TenantRouteState.Ready);
        var policy = new TenantRedirectPolicy();
        Assert.False(policy.IsAllowed(own, new Uri(HostedCallback)));
        Assert.True(await policy.AllowsRegisteredWebCallbackAsync(own, "fixture-hosted-web", new Uri(HostedCallback), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(own, "fixture-hosted-web", new Uri(HostedCallback + "/bad"), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(other, "fixture-hosted-web", new Uri(HostedCallback), apps));
    }

    [PostgresFact]
    public async Task Hosted_callback_transition_is_exact_idempotent_and_reversible()
    {
        const string next = "https://t0000-next.pandacloud.cc/oidc/callback";
        const string section = "Auth:TenantWebRegistration:";
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var config = HostedSettings(db.Database.GetConnectionString()!, HostedCallback);
        config[section + "CallbackTransition"] = "overlap";
        config[section + "AlternateRedirectUri"] = next;
        Assert.Contains("registration_conflict", (await Run(config, Environments.Development, HostedCommand)).Result);
        var created = await Run(HostedSettings(db.Database.GetConnectionString()!, HostedCallback), Environments.Development, HostedCommand);
        Assert.Contains("\"created\"", created.Result);
        Assert.Contains("\"updated\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        Assert.Contains("\"matched\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        var policy = new TenantRedirectPolicy();
        var own = new TenantContext(TenantId.Parse("t0000"), TenantProduct.PandaAuth, null,
            "t0000-auth.pandacloud.cc", 1, TenantRouteState.Ready);
        Assert.True(await Allows(HostedCallback));
        Assert.True(await Allows(next));
        Assert.False(await Allows(next + "/extra"));

        config[section + "RedirectUri"] = next;
        config[section + "AlternateRedirectUri"] = HostedCallback;
        config[section + "CallbackTransition"] = "finalize";
        Assert.Contains("\"updated\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        Assert.Contains("\"matched\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        Assert.True(await Allows(next));
        Assert.False(await Allows(HostedCallback));

        config[section + "CallbackTransition"] = "overlap";
        Assert.Contains("\"updated\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        config[section + "RedirectUri"] = HostedCallback;
        config[section + "AlternateRedirectUri"] = next;
        config[section + "CallbackTransition"] = "finalize";
        Assert.Contains("\"updated\"", (await Run(config, Environments.Development, HostedCommand)).Result);
        Assert.True(await Allows(HostedCallback));
        Assert.False(await Allows(next));

        async Task<bool> Allows(string uri)
        {
            await using var provider = PortalClientCommand.Services(db.Database.GetConnectionString()!);
            await using var lookup = provider.CreateAsyncScope();
            var apps = lookup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            return await policy.AllowsRegisteredWebCallbackAsync(own, "fixture-hosted-web", new Uri(uri), apps);
        }
    }

    [Fact]
    public async Task Rejects_mixed_arguments_before_processing_configuration()
    {
        var args = new[] { Command, "--migrate" };
        Assert.True(T0000WebRegistrationCommand.IsRequested(args));
        var result = await Run(Settings(""), Environments.Production, args);
        Assert.Equal(2, result.Code);
        Assert.Contains("command_invalid", result.Result);
    }

    [PostgresFact]
    public async Task Serializes_creation_matches_exact_profile_and_preserves_conflicts()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var config = Settings(db.Database.GetConnectionString()!);
        var runs = await Task.WhenAll(Run(config, Environments.Development, Command), Run(config, Environments.Development, Command));
        Assert.All(runs, r => Assert.Equal(0, r.Code));
        Assert.Single(runs, r => r.Result.Contains("\"created\""));
        Assert.Single(runs, r => r.Result.Contains("\"matched\""));
        var app = Assert.IsAssignableFrom<object>(await apps.FindByClientIdAsync(Id));
        Assert.Equal(1, await apps.CountAsync());
        Assert.True(await apps.ValidateClientSecretAsync(app, TestSecret));
        Assert.Equal(ApplicationTypes.Web, await apps.GetApplicationTypeAsync(app));
        Assert.Equal(ClientTypes.Confidential, await apps.GetClientTypeAsync(app));
        Assert.Equal([Callback], (await apps.GetRedirectUrisAsync(app)).ToArray());
        Assert.Empty(await apps.GetPostLogoutRedirectUrisAsync(app));
        Assert.Equal([Requirements.Features.ProofKeyForCodeExchange], (await apps.GetRequirementsAsync(app)).ToArray());
        Assert.Equal(new[] { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code }.Order(), (await apps.GetPermissionsAsync(app)).Order());

        config["Auth:LoopbackWebRegistration:ClientSecret"] = new string('y', 48);
        var wrongSecret = await Run(config, Environments.Development, Command);
        Assert.Equal(2, wrongSecret.Code);
        Assert.Contains("conflict", wrongSecret.Result);
        Assert.DoesNotContain(config["Auth:LoopbackWebRegistration:ClientSecret"]!, wrongSecret.Result);
        config["Auth:LoopbackWebRegistration:ClientSecret"] = TestSecret;

        var apex = new TenantContext(TenantId.Parse("t0000"), TenantProduct.PandaAuth, null,
            "t0000-auth.pandacloud.cc", 1, TenantRouteState.Ready);
        var otherTenant = new TenantContext(TenantId.Parse("t0042"), TenantProduct.PandaAuth, null,
            "t0042-auth.pandacloud.cc", 1, TenantRouteState.Ready);
        var zoned = new TenantContext(TenantId.Parse("t0000"), TenantProduct.PandaAuth, "s001",
            "t0000-auth.s001.pandacloud.cc", 1, TenantRouteState.Ready);
        var policy = new TenantRedirectPolicy();
        Assert.True(await policy.AllowsRegisteredWebCallbackAsync(apex, Id, new Uri(Callback), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(apex, "fixture-unregistered", new Uri(Callback), apps));
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = "fixture-without-registration-marker",
            ApplicationType = ApplicationTypes.Web,
            ClientType = ClientTypes.Confidential,
            ClientSecret = TestSecret,
            RedirectUris = { new Uri(Callback) },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        });
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(apex, "fixture-without-registration-marker", new Uri(Callback), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(apex, Id, new Uri(Callback + "/other"), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(otherTenant, Id, new Uri(Callback), apps));
        Assert.False(await policy.AllowsRegisteredWebCallbackAsync(zoned, Id, new Uri(Callback), apps));

        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        descriptor.Requirements.Clear();
        await apps.UpdateAsync(app, descriptor);
        var rejected = await Run(config, Environments.Development, Command);
        Assert.Equal(2, rejected.Code);
        Assert.Contains("conflict", rejected.Result);
        await using var verifier = PandaAuth.Server.Features.PortalClients.PortalClientCommand.Services(db.Database.GetConnectionString()!);
        await using var fresh = verifier.CreateAsyncScope();
        var reread = fresh.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var preserved = Assert.IsAssignableFrom<object>(await reread.FindByClientIdAsync(Id));
        Assert.True(await reread.ValidateClientSecretAsync(preserved, TestSecret));
        Assert.Empty(await reread.GetRequirementsAsync(preserved));
        var audit = Assert.Single(await db.AdminAuditLogs.AsNoTracking().Where(log => log.TargetId == Id).ToListAsync());
        Assert.Equal("client.register", audit.Action);
    }

    [PostgresFact]
    public async Task Requires_current_schema_without_running_migrations()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var result = await Run(Settings(db.Database.GetConnectionString()!), Environments.Development, Command);
        Assert.Equal(2, result.Code);
        Assert.Contains("schema_not_ready", result.Result);
        Assert.Empty(await db.Database.GetAppliedMigrationsAsync());
    }
}
