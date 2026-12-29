using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Infrastructure.Messaging;

// Only the dedicated, operator-approved address list applies to this pilot.
// An invitation grant or a team subject grant cannot authorize a login notice.
internal sealed class NewEnvironmentRecipients(IReadOnlySet<string> addresses)
{
    internal bool Allows(string? email) => email is not null && addresses.Contains(email);

    internal static NewEnvironmentRecipients Load(string? path)
    {
        var addresses = new HashSet<string>(StringComparer.Ordinal);
        foreach (var address in File.ReadLines(PrivateInputFile.Require(path, 1024 * 1024)))
            if (!TeamNoticeRecipients.ValidAddress(address) || !addresses.Add(address))
                throw new InvalidOperationException("Invalid new environment notice roster.");
        if (addresses.Count == 0) throw new InvalidOperationException("Empty new environment notice roster.");
        return new(addresses);
    }
}

internal sealed class NewEnvironmentDelivery(IServiceScopeFactory scopes, ILogger<NewEnvironmentDelivery> logger)
    : BackgroundService
{
    internal const string Enabled = "Email:NewEnvironmentDeliveryEnabled";

    internal const string Detection = "Auth:NewEnvironmentDetectionEnabled";

    internal static NewEnvironmentRecipients? Validate(IConfiguration config, EmailOptions options, bool production, string issuer)
    {
        if (!config.GetValue<bool>(Enabled))
        {
            if (config.GetValue<bool>(Detection))
                throw new InvalidOperationException("Login notices require delivery and an approved roster.");
            return null;
        }

        NotifyTransportHandler.ValidatePublicPair(options, production, issuer);
        NotifyTransportHandler.ValidateProducer(options);
        return NewEnvironmentRecipients.Load(config["Email:NewEnvironmentRecipientsFile"]);
    }

    internal static void Register(WebApplicationBuilder builder, string issuer)
    {
        var options = builder.Configuration.GetSection(EmailOptions.SectionName).Get<EmailOptions>() ?? new();
        var approved = Validate(builder.Configuration, options, builder.Environment.IsProduction(), issuer);
        if (approved is null) return;
        builder.Services.AddSingleton(approved);
        if (builder.Configuration.GetValue<bool>(Detection))
            builder.Services.AddScoped<NewEnvironmentLogin>();
        builder.Services.AddScoped<NewEnvironmentNotices>();
        builder.Services.AddHttpClient("new-environment-notices", client =>
        {
            client.Timeout = TimeSpan.FromSeconds(15);
            client.MaxResponseContentBufferSize = 4096;
        }).ConfigurePrimaryHttpMessageHandler(() =>
        {
            var handler = NotifyTransportHandler.Create(options);
            handler.AllowAutoRedirect = handler.UseProxy = handler.UseCookies = false;
            return handler;
        });
        builder.Services.AddKeyedScoped<NotifyEmailSender>("new-environment", (sp, _) =>
            new NotifyEmailSender(sp.GetRequiredService<IHttpClientFactory>().CreateClient("new-environment-notices"),
                Options.Create(options), sp.GetRequiredService<ILogger<NotifyEmailSender>>()));
        builder.Services.AddHostedService<NewEnvironmentDelivery>();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var queue = scope.ServiceProvider.GetRequiredService<NewEnvironmentNotices>();
                var sender = scope.ServiceProvider.GetRequiredKeyedService<NotifyEmailSender>("new-environment");
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(45));
                if (await queue.DeliverNextAsync(sender, timeout.Token)) continue;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (NotifyEmailSender.TerminalNotifyReplayException replay)
            {
                logger.LogWarning("New environment notice requires review after terminal Notify replay: {Status}", replay.Status);
            }
            catch (Exception)
            {
                logger.LogWarning("New environment notice delivery unavailable. Pending work stays with Auth.");
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
