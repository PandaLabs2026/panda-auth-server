using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Configuration;

internal static class TenantTotpActivationCommand
{
    internal const string Name = "--activate-tenant-totp-policy";

    internal static async Task<int> RunAsync(string[] args, IConfiguration configuration, TextWriter output)
    {
        if (args is not [Name, "--tenant", var expectedTenant, "--database", var expectedDatabase]
            || string.IsNullOrWhiteSpace(expectedDatabase))
            return Invalid(output, "tenant_totp_activation_arguments_invalid");

        var auth = configuration.GetSection(AuthOptions.SectionName).Get<AuthOptions>() ?? new AuthOptions();
        if (auth.TenantTotpDedicatedTenant != expectedTenant
            || TenantTotpPolicyScope.Resolve(auth, expectedTenant) is null)
            return Invalid(output, "tenant_totp_activation_tenant_mismatch");

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Default"));
            if (string.IsNullOrWhiteSpace(connection.Host) || connection.Database != expectedDatabase
                || string.IsNullOrWhiteSpace(connection.Username))
                return Invalid(output, "tenant_totp_activation_database_mismatch");

            var dbOptions = new DbContextOptionsBuilder<PandaAuthDbContext>()
                .UseNpgsql(connection.ConnectionString).UseOpenIddict().Options;
            await using var db = new PandaAuthDbContext(dbOptions);
            var clock = TimeProvider.System;
            var service = new TenantTotpPolicyService(db, Options.Create(auth), new SecurityEventWriter(db, clock), clock);
            var policy = await service.ActivateAsync(CancellationToken.None);
            if (policy is null)
                return Invalid(output, "tenant_totp_activation_refused");

            OperationalCommand.Write(output, new { valid = true, tenant = policy.Tenant, mode = policy.Mode.ToString(), policy.Revision });
            return 0;
        }
        catch (Exception exception) when (exception is NpgsqlException or DbUpdateException or ArgumentException or InvalidOperationException)
        {
            return Invalid(output, "tenant_totp_activation_failed");
        }
    }

    private static int Invalid(TextWriter output, string code)
    {
        OperationalCommand.Write(output, new { valid = false, code });
        return 2;
    }
}
