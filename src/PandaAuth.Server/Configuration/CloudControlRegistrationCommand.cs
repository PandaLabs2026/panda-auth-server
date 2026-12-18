using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
namespace PandaAuth.Server.Configuration;

/// <summary>Explicit targeted registration; never starts Web, migrates schema or runs general seed.</summary>
public static class CloudControlRegistrationCommand
{
    public const string Argument="--register-cloud-control-only";
    public const string ConsoleArgument="--register-cloud-control-console-read-and-check-only";
    public const string Audit = ConsoleArgument + "-audit";
    public const string Apply = ConsoleArgument + "-batch";
    public const string Recover = ConsoleArgument + "-recover";
    public static bool IsRequested(string[] args)=>args.Any(value=>value.StartsWith("--register-cloud-control",StringComparison.Ordinal));
    public static async Task<int> RunAsync(string[] args,IConfiguration configuration,IHostEnvironment environment,TextWriter output)
    {
        var audit = args is [Audit];
        var consoleOnly = args is [ConsoleArgument or Audit or Apply or Recover];
        if(!consoleOnly && args is not [Argument])
        {OperationalCommand.Write(output,new ConfigurationReport(1,false,[new("command","command_invalid")]));return 2;}
        try
        {
            var options=configuration.GetSection(AuthOptions.SectionName).Get<AuthOptions>()??new();
            if(options.Issuer!=CloudConfigScopes.Issuer || !audit && (!options.CloudControl.Enabled
                || options.CloudControl.ConsoleReadAndCheckOnly!=consoleOnly))
            {OperationalCommand.Write(output,new ConfigurationReport(1,false,[new("Auth:CloudControl","cloud_control_registration_closed")]));return 2;}
            if (audit)
            {
                options.CloudControl.Enabled = true;
                options.CloudControl.ConsoleReadAndCheckOnly = true;
            }
            else
            {
                var report=StartupConfiguration.Validate(configuration,environment,migrate:true);
                if(!report.Valid){OperationalCommand.Write(output,report);return 2;}
            }
            var connection = audit ? configuration["PANDA_AUTH_CLIENT_AUDIT_CONNECTION"] : configuration.GetConnectionString("Migration");
            ArgumentException.ThrowIfNullOrWhiteSpace(connection);
            var services=new ServiceCollection();services.AddLogging(logging=>logging.ClearProviders());
            services.AddDbContext<PandaAuthDbContext>(db=>db.UseNpgsql(connection).UseOpenIddict());
            services.AddOpenIddict().AddCore(core=>{core.DisableEntityCaching();core.UseEntityFrameworkCore().UseDbContext<PandaAuthDbContext>();});
            await using var provider=services.BuildServiceProvider();await using var scope=provider.CreateAsyncScope();
            await using var lease=audit ? null : await DatabaseLease.AcquireAsync(connection);
            if(!audit && (await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>().Database.GetPendingMigrationsAsync()).Any())
                throw new InvalidOperationException("CLOUD_CONTROL_SCHEMA_NOT_READY");
            var batch = args is [Apply or Recover] ? ConsoleBatch.Open(configuration, args[0] == Recover) : null;
            var counts = await CloudControlRegistration.ApplyOnlyAsync(scope.ServiceProvider,options,audit,batch);
            if (audit || batch != null)
            {
                OperationalCommand.Write(output, new { Schema=1, Valid=true, counts.Scopes, counts.Permissions });
                return 0;
            }
            var operation = consoleOnly ? "cloud-control-console-read-and-check-registration-v1" : "cloud-control-registration-only-v1";
            OperationalCommand.Write(output,new {Schema=1,Valid=true,Operation=operation});return 0;
        }
        catch(Exception)
        {
            OperationalCommand.Write(output,new ConfigurationReport(1,false,[new("Auth:CloudControl","cloud_control_registration_failed")]));return 2;
        }
    }
}
