using System.Net;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Messaging;

// Account owns committed invitations and ownership transitions. This consumer has
// no grant to replay a business command or read team data. DevEmailSender remains
// the ordinary development sender. Only these three templates use the local gateway.
internal sealed class TeamNoticeDelivery(IServiceScopeFactory scopes, ILogger<TeamNoticeDelivery> logger)
    : BackgroundService
{
    internal static void Register(IServiceCollection services, IConfiguration config, bool development, string issuer)
    {
        if (!config.GetSection("TeamNotices").Exists()) return;
        var email = config.GetSection(EmailOptions.SectionName).Get<EmailOptions>() ?? new();
        if (!development || (issuer != ApplicationGrantAuditCommand.Issuer && issuer + "/" != ApplicationGrantAuditCommand.Issuer) ||
            !Local(config["TeamNotices:Url"], out var queue) || !Local(email.NotifyUrl, out var gateway) ||
            queue == gateway || email.NotifyTenantId != "account-test" || email.NotifyProducer != "panda-auth-server" ||
            !string.IsNullOrEmpty(email.NotifyUrls) || !string.IsNullOrEmpty(email.NotifyClientCertificateFile))
            throw new InvalidOperationException("Team notices require isolated development transports.");
        var credential = ReadToken(config["TeamNotices:TokenFile"]);
        if (credential == ReadToken(email.NotifyTokenFile))
            throw new InvalidOperationException("Team notices require distinct service credentials.");

        // Bind once. No service discovery, forwarding, cookies or fallback transports.
        var accountCa = config["TeamNotices:ServerCaFile"] ?? "";
        services.AddHttpClient("team-notices-account", client =>
        {
            client.BaseAddress = queue;
            client.Timeout = TimeSpan.FromSeconds(10);
            client.DefaultRequestHeaders.Authorization = new("Bearer", credential);
            client.MaxResponseContentBufferSize = 4096;
        }).ConfigurePrimaryHttpMessageHandler(() => Handler(accountCa));
        services.AddHttpClient("team-notices-mail", client =>
        {
            client.Timeout = TimeSpan.FromSeconds(10);
            client.MaxResponseContentBufferSize = 4096;
        }).ConfigurePrimaryHttpMessageHandler(() => Handler(email.NotifyServerCaFile));
        services.AddScoped(sp =>
        {
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            var sender = new NotifyEmailSender(factory.CreateClient("team-notices-mail"), Options.Create(email),
                sp.GetRequiredService<ILogger<NotifyEmailSender>>());
            return new TeamNoticeConsumer(factory.CreateClient("team-notices-account"), sender,
                sp.GetRequiredService<PandaAuthDbContext>(), sp.GetRequiredService<TimeProvider>());
        });
        services.AddHostedService<TeamNoticeDelivery>();
    }

    private static bool Local(string? value, out Uri? uri) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri) && uri.Scheme == "https" && uri.Port > 0 &&
        uri.Host == "127.0.0.1" && uri.GetLeftPart(UriPartial.Authority) == value && uri.UserInfo.Length == 0;

    private static string ReadToken(string? file)
    {
        var secret = !string.IsNullOrEmpty(file) && File.Exists(file) ? File.ReadAllText(file).Trim() : "";
        if (secret.Length is < 32 or > 256 || secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            throw new InvalidOperationException("Invalid team notice credential.");
        return secret;
    }

    private static HttpClientHandler Handler(string ca)
    {
        var handler = NotifyTransportHandler.Create(new() { NotifyServerCaFile = ca });
        handler.UseCookies = handler.UseProxy = handler.AllowAutoRedirect = false;
        return handler;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var consumer = scope.ServiceProvider.GetRequiredService<TeamNoticeConsumer>();
                if (await consumer.ProcessAsync(stoppingToken)) continue;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception)
            {
                // Never log a recipient, lease, provider error or response.
                logger.LogWarning("Team notification unavailable. Pending delivery stays with Account.");
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}

internal sealed class TeamNoticeConsumer(
    HttpClient account, NotifyEmailSender sender, PandaAuthDbContext db, TimeProvider clock)
{
    private sealed record Notice(string Issuer, Guid DeliveryId, Guid Lease, string Kind, string? Subject,
        string? Email, DateTimeOffset? Expires);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true,
    };

    internal async Task<bool> ProcessAsync(CancellationToken ct)
    {
        using var response = await account.PostAsync("/internal/team-notices/next", null, ct);
        if (response.StatusCode == HttpStatusCode.NoContent) return false;
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json" ||
            await response.Content.ReadFromJsonAsync<Notice>(Json, ct) is not { } notice ||
            notice.Issuer != ApplicationGrantAuditCommand.Issuer || notice.DeliveryId == Guid.Empty || notice.Lease == Guid.Empty)
            throw new InvalidDataException("Invalid team notice.");

        var invitation = notice.Kind == "invitation";
        if (invitation
                ? notice.Subject != null || !SyntheticAddress(notice.Email) || notice.Expires == null
                : notice.Kind is not ("transferRequested" or "ownershipChanged") || notice.Email != null ||
                  notice.Subject is not { Length: > 0 and <= 255 } ||
                  notice.Subject.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_') ||
                  (notice.Kind == "transferRequested") != notice.Expires.HasValue)
            throw new InvalidDataException("Invalid team notice target.");

        if (notice.Expires is null || notice.Expires > clock.GetUtcNow())
        {
            var normalized = UserService.Normalize(notice.Email);
            var contact = await (
                from user in db.Users.AsNoTracking()
                where user.Audience == AccountAudience.Public && user.Status == UserStatus.Active &&
                    user.EmailConfirmed && !user.EmailActivationPending &&
                    (invitation ? user.NormalizedEmail == normalized : user.Id == notice.Subject)
                join preference in db.PublicAccountPreferences.AsNoTracking() on user.Id equals preference.UserId into prefs
                from preference in prefs.DefaultIfEmpty()
                select new { user.Email, Language = preference == null ? null : preference.Language }
            ).SingleOrDefaultAsync(ct);
            // An invitation targets exactly the supplied address, registered or not.
            // A security notice has only a subject. Resolve its verified address at delivery time.
            var email = invitation ? notice.Email : contact?.Email;
            if (email is not null && SyntheticAddress(email) &&
                (notice.Expires is null || notice.Expires > clock.GetUtcNow()))
                await sender.SendTeamNoticeAsync(email, notice.Kind, notice.DeliveryId,
                    contact?.Language == "en" ? "en" : "zh-CN", ct);
        }

        using var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new { notice.DeliveryId, notice.Lease }, Json));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var ack = await account.PostAsync("/internal/team-notices/ack", content, ct);
        // An invitation can be withdrawn, consumed or replaced while its notification is in flight.
        if (ack.StatusCode is not (HttpStatusCode.NoContent or HttpStatusCode.NotFound))
            throw new HttpRequestException("Team notice acknowledgment unavailable.");
        return true;
    }

    private static bool SyntheticAddress(string? value) =>
        value is { Length: > 0 and <= 254 } && !value.Any(char.IsControl) &&
        MailAddress.TryCreate(value, out var email) && email.Address == value &&
        (email.Host.EndsWith(".test", StringComparison.OrdinalIgnoreCase) ||
         email.Host.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase));
}
