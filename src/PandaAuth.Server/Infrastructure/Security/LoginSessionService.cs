using PublicWebClientRegistrationCommand = PandaAuth.Server.Configuration.PublicWebClientRegistrationCommand;
using PandaAuth.Server.Features.Account;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Server.Features.Profile;

namespace PandaAuth.Server.Infrastructure.Security;

/// <summary>
/// The verified account is returned only for a successful sign-in. Callers that mutate the
/// account afterwards must use it instead of the potentially stale instance they supplied.
/// </summary>
public sealed record LoginOutcome(
    bool Succeeded,
    bool IsLockedOut = false,
    bool IsNotAllowed = false,
    PandaUser? User = null,
    bool RequiresMfaReconfiguration = false);

public sealed class LoginSessionService(UserService users, TimeProvider clock, IConfiguration? configuration = null)
{
    public const string Scheme = "PandaAuth.Login.v2";
    public const string PublicScheme = "PandaAuth.PublicLogin.v1";
    public const string ReconfigurationScheme = "PandaAuth.MfaReconfiguration.v1";
    public const string StampClaim = "panda_security_stamp";
    public const string AuthenticatedAtClaim = "panda_authenticated_at";

    internal const string AccountSsoKey = "Auth:SessionState:AccountSsoEnabled";
    private const string BaseSession = "panda_account_base_session";

    internal bool AccountSsoEnabled => configuration?.GetValue<bool>(AccountSsoKey) == true &&
        configuration.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) &&
        AccountAdmission.IsUnified(configuration);

    internal bool UsesPublicSso(string? clientId) => PublicSso.Includes(configuration, clientId);

    internal static bool IsPublic(string scheme) => scheme is PublicScheme or PublicSso.Scheme;

    private static string OtherScheme(string scheme) => scheme == Scheme ? PublicScheme : Scheme;

    // Reuse the validated sign-in only. The authorization endpoint still checks the target
    // audience, grant, scope, authentication age and security version before issuing a code.
    internal async Task<(string Scheme, AuthenticateResult Ticket)> ForAuthorizationAsync(
        HttpContext context, string scheme, string? clientId, bool workspace = false)
    {
        if (!workspace && scheme == PublicScheme && UsesPublicSso(clientId))
            return (PublicSso.Scheme, await context.AuthenticateAsync(PublicSso.Scheme));
        var direct = await context.AuthenticateAsync(scheme);
        if (!AccountSsoEnabled || (!workspace && !AccountEmailLogin.Required(configuration, clientId)))
            return (scheme, direct);

        var other = OtherScheme(scheme);
        var alternate = await context.AuthenticateAsync(other);
        if (direct.Succeeded && alternate.Succeeded &&
            direct.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId) !=
            alternate.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId))
            return (scheme, AuthenticateResult.NoResult());

        if (direct.Succeeded) return (scheme, direct);
        if (alternate.Succeeded && alternate.Principal!.HasClaim(BaseSession, "true") &&
            alternate.Principal.HasClaim(AccountEmailLogin.Evidence, "true"))
            return (other, alternate);
        return (scheme, direct);
    }

    private async Task ReplaceBrowserSessionAsync(HttpContext context, ClaimsPrincipal principal, string target)
    {
        if (target == PublicSso.Scheme)
        {
            if ((await context.AuthenticateAsync(target)).Succeeded) await SignOutAsync(context, target);
            return;
        }
        if (!AccountSsoEnabled) return;
        foreach (var scheme in new[] { Scheme, PublicScheme })
        {
            var existing = await context.AuthenticateAsync(scheme);
            if (!existing.Succeeded) continue;
            if (principal.HasClaim(BaseSession, "true") || existing.Principal!.HasClaim(BaseSession, "true"))
                await SignOutAsync(context, scheme);
        }
    }

    public Task<LoginOutcome> CheckPasswordSignInAsync(PandaUser user, string password, bool lockoutOnFailure)
        => users.VerifyLoginAsync(user, password, lockoutOnFailure);

    // Credential renewal and SSO reuse do not represent interactive verification.
    internal Task CompleteLoginAsync(HttpContext context, PandaUser user, AccountAudience audience,
        bool emailLogin, string? method = null, bool registration = false, string? publicClient = null)
    {
        Task SignIn() => SignInCoreAsync(context, user, false, audience, emailLogin, method, publicClient);

        return audience == AccountAudience.Public && context.RequestServices?.GetService<NewEnvironmentLogin>() is { } login
            ? login.CompleteAsync(context, user, registration, SignIn)
            : SignIn();
    }

    public Task SignInAsync(HttpContext context, PandaUser user, bool isPersistent, AccountAudience? audience = null, bool emailLogin = false)
        => SignInCoreAsync(context, user, isPersistent, audience ?? user.Audience, emailLogin, null, null);

    /// <summary>
    /// 登录路径 MFA 挑战成功后的签入：会话自诞生起携带 MFA 事实（Method/VerifiedAt），
    /// 不经过「先签入再 MarkMfaAsync 轮换」的两步窗口。
    /// </summary>
    public Task SignInWithMfaAsync(HttpContext context, PandaUser user, string method, AccountAudience? audience = null, bool emailLogin = false)
        => SignInCoreAsync(context, user, false, audience ?? user.Audience, emailLogin,
            method ?? throw new ArgumentNullException(nameof(method)), null);

    internal async Task SignInCoreAsync(HttpContext context, PandaUser user, bool isPersistent,
        AccountAudience audience, bool emailLogin, string? method, string? publicClient)
    {
        // RecoveryCode 自 AUTH-DELIVERY-002 起可作为登录挑战的完成方式（Passkey 退役后的
        // 存量账号自救通道）：签入的 amr=recovery_code 只满足普通写操作窗，高风险操作
        // 仍需 TOTP 操作授权，不构成提权。
        if (method is not (null or MfaClaimTypes.Totp or MfaClaimTypes.RecoveryCode))
        {
            throw new ArgumentOutOfRangeException(nameof(method));
        }
        if (publicClient is not null && (!UsesPublicSso(publicClient) || audience != AccountAudience.Public || !emailLogin))
            throw new InvalidOperationException("Public sign-in is no longer available.");
        var scheme = publicClient is null ? SchemeFor(audience) : PublicSso.Scheme;
        var principal = await BuildPrincipalAsync(user, audience, method, emailLogin, scheme);
        if (AccountEntryFlow.Current(context) is { } entry)
        {
            entry.Complete(context, principal, scheme);
            if (!entry.Policy.Shared) return;
        }
        await ReplaceBrowserSessionAsync(context, principal, scheme);
        await context.SignInAsync(scheme, principal, new AuthenticationProperties { IsPersistent = isPersistent });
    }

    internal static string SchemeFor(AccountAudience audience) => audience switch
    {
        AccountAudience.Platform => Scheme,
        AccountAudience.Public => PublicScheme,
        _ => throw new ArgumentOutOfRangeException(nameof(audience)),
    };

    private async Task<ClaimsPrincipal> BuildPrincipalAsync(PandaUser user, AccountAudience audience, string? method, bool emailLogin, string scheme)
    {
        var scoped = scheme == PublicSso.Scheme;
        // Fetch again after optimistic retries; never issue a ticket from stale account state.
        var current = await users.ReloadAsync(user.Id);
        if (current is null || current.Status != UserStatus.Active || current.EmailActivationPending ||
            current.SecurityStamp != user.SecurityStamp || !Allows(current, audience) ||
            (scoped && (!current.EmailConfirmed || !AccountEmailLogin.ValidAddress(current.Email, current.NormalizedEmail))) ||
            (audience == AccountAudience.Platform && current.PlatformAccessVersion != user.PlatformAccessVersion))
            throw new InvalidOperationException("Account changed during sign-in.");
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, current.Id),
            new(StampClaim, current.SecurityStamp ?? ""),
            new(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.ForSession(current, scoped)),
            new(AuthenticatedAtClaim, clock.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new(PandaAuthClaims.SsoSessionId, Guid.NewGuid().ToString("N")),
        };
        if (emailLogin && current.EmailConfirmed && !current.EmailActivationPending)
            claims.Add(new Claim(AccountEmailLogin.Evidence, "true"));
        if ((scoped || AccountSsoEnabled) && emailLogin && current.EmailConfirmed)
            claims.Add(new Claim(BaseSession, "true"));
        if (audience == AccountAudience.Platform || (AccountSsoEnabled && emailLogin && current.Audience == AccountAudience.Platform))
            claims.Add(AccountAdmission.PlatformVersionClaim(current));
        if (method is not null)
        {
            claims.Add(new Claim(MfaClaimTypes.Method, method));
            claims.Add(new Claim(MfaClaimTypes.VerifiedAt,
                clock.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }
        return new ClaimsPrincipal(new ClaimsIdentity(claims, scheme));
    }

    internal bool Allows(PandaUser user, AccountAudience audience) =>
        AccountAdmission.Allows(user, audience, configuration);

    public async Task SignOutAsync(HttpContext context, string scheme = Scheme)
    {
        var ticket = await context.AuthenticateAsync(scheme);
        if (configuration?.GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled) == true &&
            ticket.Principal?.FindFirstValue(PandaAuthClaims.SsoSessionId) is { } sid)
            await context.RequestServices.GetRequiredService<SessionRevocationService>()
                .RevokeAsync(PandaAuthSessionApi.SsoPartition, sid, context.RequestAborted);
        await context.SignOutAsync(scheme);
    }

    public async Task SignInForMfaReconfigurationAsync(HttpContext context, PandaUser user, AccountAudience? audience = null)
    {
        var current = await users.ReloadAsync(user.Id);
        var sessionAudience = audience ?? user.Audience;
        if (current is null || current.Status != UserStatus.Active || !current.TwoFactorEnabled ||
            current.SecurityStamp != user.SecurityStamp || !Allows(current, sessionAudience) ||
            (sessionAudience == AccountAudience.Platform && current.PlatformAccessVersion != user.PlatformAccessVersion))
            throw new InvalidOperationException("MFA reconfiguration is not required.");
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, current.Id),
            new Claim(StampClaim, current.SecurityStamp ?? ""),
            new Claim(PandaAuthClaims.SecurityVersion, AccountSecurityVersion.From(current)),
            new Claim(PandaAuthClaims.SsoSessionId, Guid.NewGuid().ToString("N")),
        ], ReconfigurationScheme));
        ((ClaimsIdentity)principal.Identity!).AddClaim(sessionAudience == AccountAudience.Public
            ? new Claim(AccountAdmission.PublicLoginContextClaim, "true", ClaimValueTypes.Boolean)
            : AccountAdmission.PlatformVersionClaim(current));
        await context.SignInAsync(ReconfigurationScheme, principal,
            new AuthenticationProperties { IsPersistent = false, AllowRefresh = false });
    }

    public async Task<PandaUser?> GetReconfigurationUserAsync(HttpContext context)
    {
        var ticket = await context.AuthenticateAsync(ReconfigurationScheme);
        if (!ticket.Succeeded || ticket.Principal is null) return null;
        var user = await users.GetUserAsync(ticket.Principal);
        return user is not null && user.Status == UserStatus.Active && user.TwoFactorEnabled &&
               user.SecurityStamp == ticket.Principal.FindFirstValue(StampClaim) && AccountSecurityVersion.Matches(ticket.Principal, user)
            ? user
            : null;
    }

    public Task SignOutReconfigurationAsync(HttpContext context) => context.SignOutAsync(ReconfigurationScheme);

    /// <summary>Rotates the current IDP cookie after a verified MFA ceremony without altering its subject or lifetime.</summary>
    public async Task MarkMfaAsync(HttpContext context, string method)
    {
        if (method is not (MfaClaimTypes.Totp or MfaClaimTypes.RecoveryCode))
        {
            throw new ArgumentOutOfRangeException(nameof(method));
        }

        // A hosted action can belong to either login cookie. Never refresh the other browser session.
        var hosted = context.Request.Path.StartsWithSegments(PandaAuthProfileApi.HostedSecurityMfa);
        var ticket = hosted ? HostedSecurityHandoff.BoundTicket(context)
            : (await context.AuthenticateAsync(Scheme)).Ticket;
        if (ticket is null)
        {
            throw new InvalidOperationException("当前登录会话无效。");
        }

        var scheme = hosted ? ticket.AuthenticationScheme : Scheme;
        var identity = new ClaimsIdentity(ticket.Principal.Claims.Where(claim =>
            claim.Type is not ClaimTypes.Name and not MfaClaimTypes.Method and not MfaClaimTypes.VerifiedAt), scheme);
        identity.AddClaim(new Claim(MfaClaimTypes.Method, method));
        identity.AddClaim(new Claim(MfaClaimTypes.VerifiedAt,
            clock.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
        await context.SignInAsync(scheme, new ClaimsPrincipal(identity), ticket.Properties);
    }

    internal const string DeviceDetailsKey = "Auth:SessionState:DeviceDetailsEnabled";

    private static Task RecordSessionAsync(HttpContext context, ClaimsPrincipal principal,
        string scheme, DateTimeOffset expires, bool signedIn = false)
    {
        if (!principal.HasClaim(BaseSession, "true")) return Task.CompletedTask;
        var capture = signedIn && context.RequestServices.GetService<IConfiguration>()?.GetValue<bool>(DeviceDetailsKey) == true;
        var categories = capture ? BrowserCategories.Read(context.Request.Headers.UserAgent.ToString()) : default;
        DateTimeOffset? now = capture ? context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow() : null;
        var session = new AccountBrowserSession
        {
            SessionIdHash = SessionRevocationService.HashSessionId(PandaAuthSessionApi.SsoPartition,
                principal.FindFirstValue(PandaAuthClaims.SsoSessionId)!),
            UserId = principal.FindFirstValue(ClaimTypes.NameIdentifier)!,
            SecurityVersion = principal.FindFirstValue(PandaAuthClaims.SecurityVersion)!,
            PlatformVersion = scheme == Scheme ? long.Parse(principal.FindFirstValue(
                AccountAdmission.PlatformAccessVersionClaim)!, System.Globalization.CultureInfo.InvariantCulture) : null,
            FirstSignedInAt = now, LastValidatedAt = now,
            SystemCategory = categories.System, BrowserCategory = categories.Browser,
            ExpiresAt = expires
        };
        // Sliding cookie renewal must never replay an older authentication event.
        if (signedIn && principal.FindFirstValue(MfaClaimTypes.Method) is MfaClaimTypes.Totp or MfaClaimTypes.RecoveryCode
            && long.TryParse(principal.FindFirstValue(MfaClaimTypes.VerifiedAt), out var at))
        {
            session.MfaMethod = principal.FindFirstValue(MfaClaimTypes.Method);
            session.MfaVerifiedAt = at;
            session.MfaEventVersion = 1;
        }
        return context.RequestServices.GetRequiredService<SessionRevocationService>()
            .RecordAsync(session, context.RequestAborted);
    }

    internal static Task RecordSignInAsync(CookieSignedInContext context) =>
        RecordSessionAsync(context.HttpContext, context.Principal!, context.Scheme.Name,
            context.Properties.ExpiresUtc!.Value, signedIn: true);

    /// <summary>Each validation reads authoritative account state; a pending old read cannot restore acceptance.</summary>
    internal static async Task ValidateCookieAsync(
        CookieValidatePrincipalContext context, UserService users,
        SessionRevocationService? revocations = null)
    {
        var principal = context.Principal!;
        var ids = principal.FindAll(PandaAuthClaims.SsoSessionId).ToArray();
        if (ids.Length != 1 || !Guid.TryParseExact(ids[0].Value, "N", out _))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(context.Scheme.Name);
            return;
        }
        if (revocations is not null && await revocations.IsRevokedAsync(PandaAuthSessionApi.SsoPartition,
            principal.FindFirstValue(PandaAuthClaims.SsoSessionId)!, context.HttpContext.RequestAborted))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(context.Scheme.Name);
            return;
        }
        var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub");
        var stamp = principal.FindFirstValue(StampClaim);
        var user = await users.FindByIdAsync(userId ?? string.Empty);
        var scoped = context.Scheme.Name == PublicSso.Scheme;
        var expectedAudience = IsPublic(context.Scheme.Name) ||
            (context.Scheme.Name == ReconfigurationScheme && principal.HasClaim(AccountAdmission.PublicLoginContextClaim, "true"))
            ? AccountAudience.Public : AccountAudience.Platform;
        var configuration = context.HttpContext.RequestServices.GetService<IConfiguration>();
        if (user is null || user.Status != UserStatus.Active ||
            !AccountAdmission.Allows(user, expectedAudience, configuration) ||
            string.IsNullOrEmpty(user.SecurityStamp) || user.SecurityStamp != stamp ||
            !AccountSecurityVersion.Matches(principal, user, scoped) ||
            (scoped && (!PublicSso.Enabled(configuration) || !principal.HasClaim(BaseSession, "true") ||
                !AccountEmailLogin.Satisfied(configuration, PublicWebClientRegistrationCommand.AccountWebClient, principal, user))) ||
            (expectedAudience == AccountAudience.Platform && !AccountAdmission.MatchesPlatformVersion(user, principal)))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(context.Scheme.Name);
            return;
        }

        if (revocations is not null && principal.HasClaim(BaseSession, "true") &&
            configuration?.GetValue<bool>(DeviceDetailsKey) == true)
            await revocations.RecordValidationAsync(ids[0].Value, user.Id, context.HttpContext.RequestAborted);

        // Mirror the cookie handler's default sliding renewal, only after validation.
        if (principal.HasClaim(BaseSession, "true") && context.Options.SlidingExpiration &&
            context.Properties.AllowRefresh != false && context.Properties.IssuedUtc is { } issued &&
            context.Properties.ExpiresUtc is { } expires)
        {
            var now = context.Options.TimeProvider!.GetUtcNow();
            if (now - issued > expires - now)
                await RecordSessionAsync(context.HttpContext, principal, context.Scheme.Name, now + (expires - issued));
        }

    }
}

public static class UserStoreRegistration
{
    /// <param name="cookieSecure">会话 cookie 的 Secure 属性策略（Auth:CookieSecure）。</param>
    public static IServiceCollection AddUserStore(
        this IServiceCollection services,
        PandaAuth.Server.Configuration.CookieSecurePolicy cookieSecure = PandaAuth.Server.Configuration.CookieSecurePolicy.SameAsRequest)
        => AddUserStore(services, cookieSecure, passwordWorkLimitEnabled: false);

    public static IServiceCollection AddUserStore(this IServiceCollection services,
        PandaAuth.Server.Configuration.CookieSecurePolicy cookieSecure, bool passwordWorkLimitEnabled)
    {
        // 登录会话的 Secure 属性由 CookieSecure 决定。网关终止 TLS 后，若应用看到的是 HTTP，
        // SameAsRequest 会使 Cookie 缺少 Secure 属性，此时部署配置须显式选择 Always。
        var securePolicy = cookieSecure == PandaAuth.Server.Configuration.CookieSecurePolicy.Always
            ? CookieSecurePolicy.Always
            : CookieSecurePolicy.SameAsRequest;
        services.TryAddSingleton(TimeProvider.System);
        if (passwordWorkLimitEnabled)
        {
            services.AddHttpContextAccessor();
            services.TryAddSingleton<PasswordHashWorkLimiter>();
        }
        services.TryAddScoped<IPasswordHasher, Argon2idPasswordHasher>();
        services.TryAddScoped<SessionRevocationService>();
        services.AddScoped<UserService>();
        services.AddScoped<RoleService>();
        services.AddScoped<LoginSessionService>();
        services.AddScoped<PandaAuth.Server.Infrastructure.Persistence.AccountEntryStore>();
        services.AddAuthentication(LoginSessionService.Scheme)
            .AddCookie(LoginSessionService.Scheme, options =>
            {
                options.LoginPath = "/account/login";
                options.Events.OnSignedIn = LoginSessionService.RecordSignInAsync;
                options.Cookie.Name = LoginSessionService.Scheme;
                options.Cookie.HttpOnly = true;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = securePolicy;
                // Resolve scoped authoritative stores for each validation.
                options.Events.OnValidatePrincipal = async context =>
                {
                    await LoginSessionService.ValidateCookieAsync(
                        context,
                        context.HttpContext.RequestServices.GetRequiredService<UserService>(),
                        context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>());
                };
            })
            .AddCookie(LoginSessionService.PublicScheme, options => ConfigurePublic(options, LoginSessionService.PublicScheme))
            .AddCookie(PublicSso.Scheme, options => ConfigurePublic(options, PublicSso.Scheme))
            .AddCookie(LoginSessionService.ReconfigurationScheme, options =>
            {
                options.Cookie.Name = LoginSessionService.ReconfigurationScheme;
                options.Cookie.HttpOnly = true;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = securePolicy;
                options.Events.OnValidatePrincipal = async context =>
                {
                    await LoginSessionService.ValidateCookieAsync(
                        context,
                        context.HttpContext.RequestServices.GetRequiredService<UserService>(),
                        context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>());
                };
            });
        return services;

        void ConfigurePublic(CookieAuthenticationOptions options, string scheme)
        {
            options.LoginPath = "/account/public/login";
            options.Events.OnSignedIn = LoginSessionService.RecordSignInAsync;
            options.Cookie.Name = scheme;
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = scheme == PublicSso.Scheme ? CookieSecurePolicy.Always : securePolicy;
            options.Events.OnValidatePrincipal = context => LoginSessionService.ValidateCookieAsync(
                context,
                context.HttpContext.RequestServices.GetRequiredService<UserService>(),
                context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>());
        }
    }
}
