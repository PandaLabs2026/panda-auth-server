namespace PandaAuth.Server.Features.Account;

internal sealed class AccountPageText(HttpRequest request)
{
    // Account sends the active UI language. Do not forward raw request values to Notify.
    internal static string PreferredLocale(HttpRequest? request)
    {
        // Only full-page Account forms use the presentation hint. API writes send
        // the active UI language explicitly, even after a switch in another tab.
        if (request is not null && BrowserLogin.IsAccount(request) &&
            request.Headers["Sec-Fetch-Mode"] == "navigate" &&
            request.Cookies["panda.entry.lang"] is "en" or "zh-CN")
            return request.Cookies["panda.entry.lang"]!;
        var languages = request?.GetTypedHeaders().AcceptLanguage;
        var preferred = languages?.Where(item => item.Quality is null or > 0)
            .OrderByDescending(item => item.Quality ?? 1)
            .Select(item => item.Value.ToString().Split('-')[0].ToLowerInvariant())
            .FirstOrDefault(language => language is "en" or "zh");
        return preferred == "en" ? "en" : "zh-CN";
    }

    public string Language { get; } = BrowserLogin.IsAccount(request) ? PreferredLocale(request) : "zh-CN";

    public string T(string text) => Language != "en" ? text : text switch
    {
        "登录" => "Sign in",
        "使用 Panda Labs 账号登录，验证后继续刚才的操作。" => "Sign in with your Panda Labs account to continue where you left off.",
        "邮箱" => "Email",
        "用户名" => "Username",
        "密码" => "Password",
        "忘记密码？" => "Forgot password?",
        "激活管理员创建的账号" => "Activate an account created by your administrator",
        "验证恢复邮箱" => "Verify recovery email",
        "注册并开通工作区" => "Sign up and create a workspace",
        "注册账号" => "Create an account",
        "如果这个邮箱可以注册，你将收到验证码。" => "If this email address is eligible, you’ll receive a verification code.",
        "邮箱验证码" => "Email verification code",
        "设置密码" => "Create a password",
        "完成注册" => "Create account",
        "发送验证码" => "Send verification code",
        "已有账号？登录" => "Already have an account? Sign in",
        "安全验证" => "Security verification",
        "输入认证器验证码" => "Authenticator code",
        "验证并登录" => "Verify and sign in",
        "使用恢复码" => "Recovery code",
        "使用恢复码登录" => "Sign in with a recovery code",
        "恢复码单次有效；验证成功后请尽快在账户中心重新绑定验证方式。" => "Each recovery code works once. After signing in, set up your authenticator again in Panda Account.",
        "返回登录" => "Back to sign in",
        "无法完成安全验证：账号没有任何可用的验证方式（Passkey 已退役，且无未使用的恢复码）。" => "No verification method or unused recovery code is available for this account.",
        "请联系管理员重置两步验证，重置后重新登录并绑定 TOTP 验证器。" => "Ask your administrator to reset two-step verification. Then sign in again and set up an authenticator.",
        "激活账号" => "Activate account",
        "忘记密码" => "Forgot password",
        "注册邮箱" => "Account email",
        "发送激活令牌" => "Send activation code",
        "发送恢复令牌" => "Send recovery code by email",
        "重置密码" => "Reset password",
        "邮件中的激活令牌" => "Activation code from your email",
        "邮件中的恢复令牌" => "Recovery code from your email",
        "新密码（至少 10 位，含大小写、数字与符号）" => "New password (at least 10 characters, including uppercase and lowercase letters, a number and a symbol)",
        "重新发送激活令牌" => "Resend activation code",
        "重新发送恢复令牌" => "Resend recovery email",
        "确认邮箱" => "Confirm email",
        "发送确认令牌" => "Send confirmation code",
        "邮件中的确认令牌" => "Confirmation code from your email",
        "登录邮箱已更换" => "Sign-in email changed",
        "请使用新邮箱重新登录。" => "Sign in again with your new email address.",
        "返回 PandaAccount 登录" => "Back to Panda Account sign-in",
        "收到恢复邮件的新邮箱" => "New email address that received the recovery message",
        "验证并更换邮箱" => "Verify and change email",
        "确认新邮箱" => "Confirm new email",
        "当前邮箱验证令牌（未启用验证器时必填）" => "Code sent to your current email (required without an authenticator)",
        "发送到新邮箱的确认令牌" => "Confirmation code sent to your new email",
        "确认更换邮箱" => "Confirm email change",
        "取消并返回 PandaAccount" => "Cancel and return to Panda Account",
        "更换邮箱" => "Change email",
        "新邮箱" => "New email",
        "当前密码" => "Current password",
        "验证器动态码（已启用时填写）" => "Authenticator code (if enabled)",
        "发送新邮箱确认令牌" => "Send confirmation code to new email",
        "修改密码" => "Change password",
        "取消并返回" => "Cancel and go back",
        "修改成功后需使用新密码重新登录，所有已登录设备将被下线。" => "Changing your password signs you out on all devices. Sign in again with your new password.",
        "令牌错误、已使用或已过期。" => "The code is invalid, already used or expired.",
        "如果该账号等待激活，请查收邮件中的一次性令牌。" => "If this account is awaiting activation, check your email for a one-time code.",
        "如果该邮箱存在可恢复的账号，恢复令牌已发送，请查收（20 分钟内有效）。" => "If this email is linked to an eligible account, we sent a code that expires in 20 minutes.",
        "如果账号邮箱尚未确认，确认令牌已发送。" => "If your email has not been confirmed, we sent a confirmation code.",
        "密码已修改，请使用新密码重新登录。" => "Your password was changed. Sign in again with your new password.",
        "密码已重置，请使用新密码登录。" => "Your password was reset. Sign in with your new password.",
        "尝试过于频繁，请稍后再试。" => "Too many attempts. Try again later.",
        "已安全退出。" => "You’re signed out.",
        "当前密码不正确。" => "The current password is incorrect.",
        "恢复令牌无效、已过期或新邮箱不可用。" => "The recovery code is invalid or expired, or the new email is unavailable.",
        "恢复码无效或已使用。" => "The recovery code is invalid or already used.",
        "新密码不合规。" => "The new password does not meet the requirements.",
        "无法变更邮箱，请检查目标地址。" => "Unable to change your email. Check the new address.",
        "无法完成注册。请检查验证码和密码，或返回登录。" => "Unable to sign up. Check the code and password or go back to sign in.",
        "暂时无法核验密码安全性，请稍后再试。" => "We can’t check your password’s security right now. Try again later.",
        "用户名或密码错误。" => "Incorrect username or password.",
        "登录邮箱已更新，请重新登录。" => "Sign-in email updated. Sign in again.",
        "该密码出现在已知泄露库中，请更换新密码。" => "This password appeared in a data breach. Choose another password.",
        "请先确认当前邮箱。" => "Confirm your current email first.",
        "请输入恢复码。" => "Enter your recovery code.",
        "请输入验证器中最新的动态码。" => "Enter the latest code from your authenticator.",
        "请输入验证码。" => "Enter the verification code.",
        "账号已激活，请使用邮箱和新密码登录。" => "Account activated. Sign in with your email and new password.",
        "邮箱已确认。" => "Email confirmed.",
        "邮箱或密码错误。" => "Incorrect email or password.",
        "验证码错误、已过期或已被使用。" => "The verification code is invalid, expired or already used.",
        _ => text,
    };
}
