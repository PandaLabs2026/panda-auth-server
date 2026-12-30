namespace PandaAuth.Server.Infrastructure.Messaging;

/// <summary>
/// 邮件发送抽象：通用业务邮件 + 密码重置安全通知（通知属安全语义，单列方法便于实现侧
/// 统一加日志/脱敏口径）。实现按环境切换（生产 ResendEmailSender / 开发 DevEmailSender）。
/// </summary>
public interface IEmailSender
{
    Task SendAccountNoticeAsync(string email, AccountNotice notice, Guid deliveryId, CancellationToken ct)
        => throw new NotSupportedException("Account security notices are not configured.");

    Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct);

    // Preserve the existing direct sender and test-host contract. Notify uses its template instead.
    Task SendPublicRegistrationAsync(string email, string proof, Guid challengeId, CancellationToken ct) =>
        SendAsync(email, "验证你的邮箱",
            $"<p>你的注册验证码为 <strong>{proof}</strong>，20 分钟内有效。</p>", ct);

    Task SendAdminActivationAsync(string email, string token, Guid proofId, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.AdminActivation(token);
        return SendAsync(email, subject, html, ct);
    }

    // Must explicitly support the separate template and durable delivery identity.
    Task SendProfileContactVerificationAsync(string email, string token, Guid deliveryId, CancellationToken ct)
        => throw new NotSupportedException("Profile contact delivery is not configured.");

    /// <summary>密码重置成功后的安全通知：收件人是账号持有人，内容见 EmailTemplates.PasswordResetNotice。</summary>
    Task SendPasswordResetNoticeAsync(string email, CancellationToken ct);

    Task SendEmailConfirmationAsync(string email, string token, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.EmailConfirmation(token);
        return SendAsync(email, subject, html, ct);
    }

    Task SendCurrentEmailProofAsync(string email, string token, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.CurrentEmailProof(token);
        return SendAsync(email, subject, html, ct);
    }

    Task SendEmailChangeConfirmationAsync(string email, string token, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.EmailChange(token);
        return SendAsync(email, subject, html, ct);
    }

    Task SendPasswordResetTokenAsync(string email, string token, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.PasswordReset(token);
        return SendAsync(email, subject, html, ct);
    }

    Task SendEmailChangeNoticeAsync(string email, CancellationToken ct)
    {
        var (subject, html) = EmailTemplates.EmailChangeNotice();
        return SendAsync(email, subject, html, ct);
    }
}
