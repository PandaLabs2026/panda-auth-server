using PandaAuth.Server.Features.Account;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace PandaAuth.Server.Infrastructure.Messaging;

/// <summary>
/// P1 transport-first sender: products keep their current templates and call the
/// shared notification gateway for durable outbox/retry/audit. Direct Resend remains
/// available with Email:Transport=Resend as the break-glass path.
/// </summary>
public sealed class NotifyEmailSender : IEmailSender
{
    private static readonly Regex Tags = new("<[^>]+>", RegexOptions.Compiled);
    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.Compiled);
    private readonly HttpClient _http;
    private readonly EmailOptions _options;
    private readonly ILogger<NotifyEmailSender> _logger;
    private readonly string? _token;
    private readonly string[] _urls;
    private readonly IHttpContextAccessor? _context;

    public NotifyEmailSender(HttpClient http, IOptions<EmailOptions> options, ILogger<NotifyEmailSender> logger,
        IHttpContextAccessor? context = null)
    {
        _context = context;
        _http = http;
        _options = options.Value;
        _logger = logger;
        _urls = ResolveUrls(_options);
        if (!string.IsNullOrWhiteSpace(_options.NotifyTokenFile))
        {
            if (!File.Exists(_options.NotifyTokenFile))
            {
                throw new FileNotFoundException("Email:NotifyTokenFile was not found.", _options.NotifyTokenFile);
            }

            _token = File.ReadAllText(_options.NotifyTokenFile).Trim();
        }

        if (string.IsNullOrWhiteSpace(_token) && string.IsNullOrWhiteSpace(_options.NotifyClientCertificateFile))
        {
            throw new InvalidOperationException("Notify transport requires NotifyTokenFile or NotifyClientCertificateFile.");
        }
    }

    public Task SendAccountNoticeAsync(string email, AccountNotice notice, Guid deliveryId, CancellationToken ct)
        => SendTemplateAsync(email, AccountSecurityNotices.Key(notice), null, ct,
            $"auth-notice:{deliveryId:N}", privateContact: true);

    public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) =>
        SendTemplateAsync(email, "password-reset-notice", null, ct);

    public Task SendEmailConfirmationAsync(string email, string token, CancellationToken ct) =>
        SendTemplateAsync(email, "email-confirmation", TokenVariables(token), ct);

    public Task SendPublicRegistrationAsync(string email, string proof, Guid challengeId, CancellationToken ct)
    {
        if (challengeId == Guid.Empty) throw new ArgumentException("Missing registration challenge.", nameof(challengeId));
        return SendTemplateAsync(email, "email-confirmation", TokenVariables(proof), ct,
            $"auth-registration:{challengeId:N}", privateContact: true, verifyReceipt: true);
    }

    public Task SendAdminActivationAsync(string email, string token, Guid proofId, CancellationToken ct)
    {
        if (proofId == Guid.Empty) throw new ArgumentException("Missing activation proof.", nameof(proofId));
        return SendTemplateAsync(email, "account-activation", TokenVariables(token), ct,
            $"auth-activation:{proofId:N}", privateContact: true, verifyReceipt: true);
    }

    public Task SendCurrentEmailProofAsync(string email, string token, CancellationToken ct) =>
        SendTemplateAsync(email, "email-change-current", TokenVariables(token), ct, privateContact: true);

    public Task SendEmailChangeConfirmationAsync(string email, string token, CancellationToken ct) =>
        SendTemplateAsync(email, "email-change", TokenVariables(token), ct);

    public Task SendPasswordResetTokenAsync(string email, string token, CancellationToken ct) =>
        SendTemplateAsync(email, "password-reset-token", TokenVariables(token), ct);

    public Task SendEmailChangeNoticeAsync(string email, CancellationToken ct) =>
        SendTemplateAsync(email, "email-change-notice", null, ct);

    public Task SendProfileContactVerificationAsync(string email, string token, Guid deliveryId, CancellationToken ct) =>
        SendTemplateAsync(email, "profile-contact-verification", TokenVariables(token), ct,
            $"auth-profile-contact:{deliveryId:N}", privateContact: true);

    // Only for a committed Auth event. The producer owns the frozen recipient,
    // locale and delivery ID. A retry must not consult the current HTTP request.
    internal async Task<bool> SendNewEnvironmentLoginAsync(
        PandaAuth.Server.Domain.PandaUser user, Guid eventId, string subject,
        string verifiedEmail, string locale, CancellationToken ct)
    {
        if (eventId == Guid.Empty || string.IsNullOrWhiteSpace(subject) || user.Id != subject ||
            !user.EmailConfirmed || user.EmailActivationPending || string.IsNullOrWhiteSpace(verifiedEmail) ||
            user.Email != verifiedEmail || locale is not ("zh-CN" or "en"))
            return false;

        await SendTemplateAsync(verifiedEmail, "new-environment-login-notice", null, ct,
            $"auth-new-environment:{eventId:N}", privateContact: true, language: locale, verifyReceipt: true);
        return true;
    }

    internal Task SendTeamNoticeAsync(string email, string kind, Guid deliveryId, string language, CancellationToken ct)
        => SendTemplateAsync(email, kind switch
        {
            "invitation" => "team-invitation",
            "transferRequested" => "team-transfer-requested",
            "ownershipChanged" => "team-ownership-changed",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        }, null, ct, $"auth-team:{deliveryId:N}", privateContact: true, language: language, verifyReceipt: true);

    internal sealed class TerminalNotifyReplayException(string status) : InvalidOperationException
    {
        public string Status { get; } = status;
    }

    private sealed record Acceptance(Guid MessageId, string Status, bool Replayed);
    private static readonly System.Text.Json.JsonSerializerOptions ReceiptJson = new(System.Text.Json.JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false, PropertyNameCaseInsensitive = false, RespectRequiredConstructorParameters = true,
    };

    private Task SendTemplateAsync(
        string email,
        string templateKey,
        IReadOnlyDictionary<string, string>? variables,
        CancellationToken ct, string? deliveryKey = null, bool privateContact = false,
        string? language = null, bool verifyReceipt = false)
    {
        var payload = new
        {
            tenantId = _options.NotifyTenantId,
            product = "panda-auth",
            templateKey,
            locale = language ?? AccountPageText.PreferredLocale(_context?.HttpContext?.Request),
            to = email,
            variables = variables ?? new Dictionary<string, string>(StringComparer.Ordinal),
            idempotencyKey = deliveryKey ?? BuildIdempotencyKey(email, templateKey, ""),
        };

        return PostAsync("/v1/messages", payload, email, $"template:{templateKey}", ct, privateContact, verifyReceipt);
    }

    private static Dictionary<string, string> TokenVariables(string token) =>
        new(StringComparer.Ordinal) { ["token"] = token };

    public async Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct)
    {
        var payload = new
        {
            tenantId = _options.NotifyTenantId,
            product = "panda-auth",
            to = email,
            subject,
            text = ToPlainText(htmlBody),
            html = htmlBody,
            idempotencyKey = BuildIdempotencyKey(email, subject, htmlBody),
        };

        await PostAsync("/v1/messages/raw", payload, email, subject, ct);
    }

    private async Task PostAsync(string path, object payload, string email, string subjectForLog, CancellationToken ct,
        bool privateContact = false, bool verifyReceipt = false)
    {
        Exception? lastError = null;
        foreach (var baseUrl in _urls)
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                new Uri(new Uri(baseUrl.TrimEnd('/') + "/"), path.TrimStart('/')))
            {
                Content = JsonContent.Create(payload),
            };
            AddHeaders(request);

            HttpResponseMessage response;
            try
            {
                response = await _http.SendAsync(request, ct);
            }
            catch (HttpRequestException ex)
            {
                lastError = ex;
                continue;
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
            {
                lastError = ex;
                continue;
            }

            using (response)
            {
                if ((int)response.StatusCode >= 500)
                {
                    lastError = new HttpRequestException($"Notify API returned {(int)response.StatusCode}.");
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogError(
                        "Notify transactional delivery failed email={Email} status={Status}",
                        privateContact ? "[profile-contact]" : MaskEmail(email),
                        (int)response.StatusCode);
                    throw new InvalidOperationException($"Notify API returned {(int)response.StatusCode}.");
                }

                if (verifyReceipt)
                {
                    if (response.StatusCode != HttpStatusCode.Accepted ||
                        response.Content.Headers.ContentType?.MediaType != "application/json" ||
                        await response.Content.ReadFromJsonAsync<Acceptance>(ReceiptJson, ct) is not { } accepted ||
                        accepted.MessageId == Guid.Empty)
                        throw new InvalidOperationException("Notify acceptance is unconfirmed.");
                    if (accepted.Replayed && accepted.Status is "expired" or "failed" or "rejected")
                        throw new TerminalNotifyReplayException(accepted.Status);
                    if (accepted.Status is not ("pending" or "leased" or "retrying" or "delivered" or "unknown"))
                        throw new InvalidOperationException("Notify acceptance is unconfirmed.");
                }
            }

            _logger.LogInformation("Notify transactional delivery accepted email={Email} subject={Subject}", privateContact ? "[profile-contact]" : MaskEmail(email), subjectForLog);
            return;
        }

        _logger.LogError(
            "Notify transactional delivery failed email={Email} error={Error}",
            privateContact ? "[profile-contact]" : MaskEmail(email),
            privateContact ? "transport_failed" : lastError?.Message);
        throw new InvalidOperationException("All notify endpoints failed.", privateContact ? null : lastError);
    }

    private void AddHeaders(HttpRequestMessage request)
    {
        if (!string.IsNullOrWhiteSpace(_token))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        }

        if (!string.IsNullOrWhiteSpace(_options.NotifyProducer))
        {
            request.Headers.Add("X-Notify-Producer", _options.NotifyProducer);
        }
    }

    internal static string[] ResolveUrls(EmailOptions options)
    {
        var configured = string.IsNullOrWhiteSpace(options.NotifyUrls) ? options.NotifyUrl : options.NotifyUrls;
        var urls = configured.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (urls.Length == 0)
        {
            throw new InvalidOperationException("Notify transport requires NotifyUrl or NotifyUrls.");
        }

        return urls;
    }

    private static string BuildIdempotencyKey(string email, string subject, string html)
    {
        var bucket = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmm", System.Globalization.CultureInfo.InvariantCulture);
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{email}|{subject}|{html}|{bucket}")));
        return $"auth:{hash}";
    }

    private static string ToPlainText(string html)
    {
        var text = Tags.Replace(html, " ");
        text = WebUtility.HtmlDecode(text);
        return Whitespace.Replace(text, " ").Trim();
    }

    private static string MaskEmail(string email)
    {
        var at = email.LastIndexOf('@');
        if (at <= 0)
        {
            return "***";
        }

        var local = email[..at];
        var head = local.Length <= 2 ? local : local[..2];
        return $"{head}***{email[at..]}";
    }
}
