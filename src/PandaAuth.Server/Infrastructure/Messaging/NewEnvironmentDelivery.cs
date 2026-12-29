using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;

namespace PandaAuth.Server.Infrastructure.Messaging;

internal sealed class NewEnvironmentDelivery(IServiceScopeFactory scopes, ILogger<NewEnvironmentDelivery> logger)
    : BackgroundService
{
    internal const string Enabled = "Email:NewEnvironmentDeliveryEnabled";

    internal static void Validate(EmailOptions options, bool production, string issuer)
    {
        if (!production || (issuer != ApplicationGrantAuditCommand.Issuer && issuer + "/" != ApplicationGrantAuditCommand.Issuer) ||
            !options.Transport.Equals("Notify", StringComparison.OrdinalIgnoreCase) ||
            options.NotifyProducer != "panda-auth-server" || string.IsNullOrWhiteSpace(options.NotifyTenantId) ||
            options.NotifyTenantId.Equals("account-test", StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrWhiteSpace(options.NotifyTokenFile) || string.IsNullOrWhiteSpace(options.NotifyClientCertificateFile) ||
            string.IsNullOrWhiteSpace(options.NotifyServerCaFile) ||
            NotifyEmailSender.ResolveUrls(options).Any(url =>
                !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                uri.UserInfo.Length + uri.Fragment.Length + uri.Query.Length != 0 || uri.AbsolutePath != "/"))
            throw new InvalidOperationException("New environment delivery requires the public Auth and private Notify pair.");
    }

    internal static void Register(WebApplicationBuilder builder, string issuer)
    {
        if (!builder.Configuration.GetValue<bool>(Enabled)) return;
        var options = builder.Configuration.GetSection(EmailOptions.SectionName).Get<EmailOptions>() ?? new();
        Validate(options, builder.Environment.IsProduction(), issuer);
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
