using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Messaging;

public enum AccountNotice
{
    PasswordChanged,
    AuthenticatorChanged,
    RecoveryCodesGenerated,
    RecoveryCodeUsed,
    OtherDevicesSignedOut,
}

public sealed class AccountSecurityNotices(IEmailSender sender, ILogger<AccountSecurityNotices> logger)
{
    internal static string Key(AccountNotice notice) => notice switch
    {
        AccountNotice.PasswordChanged => "password-change-notice",
        AccountNotice.AuthenticatorChanged => "authenticator-change-notice",
        AccountNotice.RecoveryCodesGenerated => "recovery-codes-generated-notice",
        AccountNotice.RecoveryCodeUsed => "recovery-code-used-notice",
        AccountNotice.OtherDevicesSignedOut => "other-devices-signed-out-notice",
        _ => throw new ArgumentOutOfRangeException(nameof(notice)),
    };

    // The action is already committed. Never retry the action or log provider exceptions.
    internal async Task SendAsync(PandaUser user, AccountNotice notice)
    {
        if (!user.EmailConfirmed || string.IsNullOrWhiteSpace(user.Email)) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await sender.SendAccountNoticeAsync(user.Email, notice, Guid.NewGuid(), timeout.Token);
        }
        catch (Exception)
        {
            logger.LogError("Account security notice delivery failed for {Notice}", notice);
        }
    }
}
