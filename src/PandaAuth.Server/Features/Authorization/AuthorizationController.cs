using System.Collections.Immutable;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Features.Account;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using PandaAuth.Server.Features.Profile;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using PandaAuth.Shared;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Features.Authorization;

[Route("~/connect")]
public sealed class AuthorizationController(
    UserService userManager,
    LoginSessionService signInManager,
    ClaimsPolicyService claimsPolicy,
    IOpenIddictScopeManager scopeManager,
    ITenantContextAccessor tenantContextAccessor,
    TenantRedirectPolicy tenantRedirectPolicy,
    TimeProvider clock,
    LoginMfaChallengeService? challenges = null) : Controller
{
    internal const string SuppressLegacyNameKey = "Profile:SuppressLegacyOidcName";

    [HttpGet("authorize")]
    // 不挂 [Authorize]：它会在动作前抢先把未认证请求 302 到登录页，使 prompt=none 无法按 OIDC
    // 以 error=login_required 回 redirect_uri。认证改为动作内手动 AuthenticateAsync，
    // 挑战/报错语义（prompt/max_age/租户/账号状态）全部在协议层统一裁决。
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法解析 OIDC 授权请求。");

        if (request.GetScopes().Any(IsNativeOnlyScope)
            || NativeResourceClient.IsConfiguredClient(HttpContext.RequestServices.GetService<IConfiguration>(), request.ClientId))
            return InvalidNativeScope();

        if (tenantContextAccessor.Current is { } tenant
            && (!Uri.TryCreate(request.RedirectUri, UriKind.Absolute, out var redirectUri)
                || (!tenantRedirectPolicy.IsAllowed(tenant, redirectUri, request.ClientId)
                    && !await tenantRedirectPolicy.AllowsRegisteredWebCallbackAsync(tenant, request.ClientId, redirectUri,
                        HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>(),
                        HttpContext.RequestAborted))))
        {
            return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidRequest,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "redirect_uri 必须属于当前租户。",
            }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var admission = HttpContext.RequestServices.GetRequiredService<AccountAdmission>();
        var audience = await admission.ResolveAsync(request.ClientId, HttpContext.RequestAborted);
        if (audience is null || (request.ClientId == OrganizationClient.Id && !OrganizationClient.Allows(
                request, audience, signInManager.AccountSsoEnabled, tenantContextAccessor.Current is not null)))
            return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var isRegistration = Request.Query.TryGetValue(PandaAuthPublicRegistration.IntentParameter, out var registration);
        if (isRegistration &&
            (registration.Count != 1 || registration[0] != PandaAuthPublicRegistration.IntentValue ||
             audience != AccountAudience.Public ||
             !PublicRegistrationController.EnabledFor(HttpContext.RequestServices.GetRequiredService<IConfiguration>(), request.ClientId) ||
             string.IsNullOrWhiteSpace(request.ClientId) ||
             string.IsNullOrWhiteSpace(request.Nonce) || string.IsNullOrWhiteSpace(request.State) ||
             request.ResponseType != ResponseTypes.Code || request.CodeChallengeMethod != CodeChallengeMethods.Sha256 ||
             !await admission.AllowsRegistrationAsync(request.ClientId, HttpContext.RequestAborted)))
        {
            return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidRequest,
            }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var workspace = ApplicationGrantValidation.IdentityCallback(HttpContext.RequestServices.GetService<IConfiguration>(), request);
        var independent = workspace || ApplicationGrantValidation.UsesIndependentAdmission(
            HttpContext.RequestServices.GetService<IConfiguration>(), request.ClientId);
        var publicSso = signInManager.UsesPublicSso(request.ClientId);
        if (publicSso && (audience != AccountAudience.Public || independent || tenantContextAccessor.Current is not null))
            return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (independent && (audience != AccountAudience.Platform || tenantContextAccessor.Current is not null))
            return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var loginAudience = independent ? AccountAudience.Public : audience.Value;
        AccountEntryPolicy? entry = null;
        if (AccountEntryPolicy.Selected(HttpContext, request.ClientId))
        {
            entry = AccountEntryPolicy.Read(HttpContext);
            if (entry is null || audience != AccountAudience.Public || independent || tenantContextAccessor.Current is not null ||
                request.ClientId != entry.ClientId || request.RedirectUri != entry.RedirectUri ||
                request.ResponseType != ResponseTypes.Code || request.CodeChallengeMethod != CodeChallengeMethods.Sha256 ||
                string.IsNullOrWhiteSpace(request.CodeChallenge) || string.IsNullOrWhiteSpace(request.Nonce) ||
                string.IsNullOrWhiteSpace(request.State))
                return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var scheme = LoginSessionService.SchemeFor(loginAudience);
        var (loginScheme, authResult) = entry is { Shared: false }
            ? (scheme, AuthenticateResult.NoResult())
            : await signInManager.ForAuthorizationAsync(HttpContext, scheme, request.ClientId, workspace);
        if (entry is not null && !request.HasPromptValue(PromptValues.None))
        {
            var resumed = await AccountEntryFlow.ResumeAsync(HttpContext, Request.PathBase + Request.Path + Request.QueryString, authResult);
            if (resumed is null) return LocalRedirect(AccountEntryFlow.Error);
            authResult = resumed;
        }
        if (authResult is not { Succeeded: true })
        {
            // prompt=none：客户端声明不得出现交互界面——未认证时按 OIDC 必须把
            // error=login_required 302 回 redirect_uri，而不是把用户送去登录页。
            if (request.HasPromptValue(PromptValues.None)) return LoginRequired("用户未认证，而请求要求不进行交互（prompt=none）。");
            if (entry is not null)
                return await AccountEntryFlow.StartAsync(HttpContext, request, entry,
                    BuildAuthenticationRedirectUri(request, removeRegistrationIntent: true), isRegistration);
            if (isRegistration)
            {
                var transaction = new PublicRegistrationIntent(Guid.NewGuid(), request.ClientId!, request.Nonce!,
                    PublicRegistrationController.HashState(request.State!), BuildAuthenticationRedirectUri(request, removeRegistrationIntent: true),
                    request.RedirectUri == "https://bamboo.pandacloud.cc/callback/pandaauth", publicSso);
                var protector = HttpContext.RequestServices.GetRequiredService<IDataProtectionProvider>()
                    .CreateProtector(PublicRegistrationController.IntentPurpose).ToTimeLimitedDataProtector();
                var intent = protector.Protect(JsonSerializer.Serialize(transaction), TimeSpan.FromMinutes(20));
                return RedirectToAction(nameof(PublicRegistrationController.Index), "PublicRegistration", new { intent });
            }


            return ChallengeLogin(request, loginAudience);
        }

        // Legacy or malformed cookies must establish a new real login, never synthesize "now".
        if (!FleetHumanPrincipalClaims.TryReadAuthenticationTime(authResult.Principal, LoginSessionService.AuthenticatedAtClaim, out var authenticatedAt))
        {
            if (entry is not { Shared: false }) await signInManager.SignOutAsync(HttpContext, loginScheme);
            if (request.HasPromptValue(PromptValues.None)) return LoginRequired("当前会话不包含有效的认证时间，且请求要求不进行交互（prompt=none）。");
            if (entry is not null)
                return await AccountEntryFlow.StartAsync(HttpContext, request, entry,
                    BuildAuthenticationRedirectUri(request, removeRegistrationIntent: true), false);
            return ChallengeLogin(request, loginAudience);
        }

        var user = await userManager.GetUserAsync(authResult.Principal!);
        if (user is null || user.Status != UserStatus.Active)
        {
            if (entry is not { Shared: false }) await signInManager.SignOutAsync(HttpContext, loginScheme);
            return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "账号不存在或已被冻结。",
            }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (!admission.Allows(user, loginAudience))
            return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        // 邮箱确认门（与 Admin 面的 RequireConfirmedEmailAttribute 对齐）：未确认邮箱不发授权码，
        // 否则 admin 建号后用户无需验邮箱即可拿到带 email claim 的令牌。刻意保留登录能力——
        // 自助确认邮件流程（重发/点击确认链接）需要用户先登录才能操作，把登录也锁死会形成死锁。
        if (!user.EmailConfirmed)
        {
            return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "邮箱未确认，请先完成邮箱验证。",
            }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        // prompt=login / max_age 超龄：客户端要求一次比当前会话更新的认证。先注销当前会话再挑战，
        // 强制回登录页——静默放行会让过期会话继续发码，auth_time 语义失真（Fleet auth_time 契约）。
        var requiresReauthentication = request.HasPromptValue(PromptValues.Login) ||
            !AccountEmailLogin.Satisfied(HttpContext.RequestServices.GetService<IConfiguration>(), request.ClientId, authResult.Principal, user, workspace) ||
            (!independent && audience == AccountAudience.Platform && !AccountAdmission.MatchesPlatformVersion(user, authResult.Principal)) ||
            !AccountSecurityVersion.Matches(authResult.Principal, user, publicSso) ||
            ExceedsMaxAge(request.MaxAge, authenticatedAt, clock.GetUtcNow().ToUnixTimeSeconds());
        if (requiresReauthentication)
        {
            if (entry is not { Shared: false }) await signInManager.SignOutAsync(HttpContext, loginScheme);
            if (request.HasPromptValue(PromptValues.None)) return LoginRequired("当前会话不满足认证新鲜度要求，且请求要求不进行交互（prompt=none）。");
            if (entry is not null)
                return await AccountEntryFlow.StartAsync(HttpContext, request, entry,
                    BuildAuthenticationRedirectUri(request, removeRegistrationIntent: true), false);
            return ChallengeLogin(request, loginAudience);
        }

        var principal = await CreatePrincipalAsync(user, request.GetScopes(), authResult.Principal, audience: audience.Value, independent: independent, workspace: workspace, client: request.ClientId);

        if (!await HttpContext.RequestServices.GetRequiredService<ApplicationGrantValidation>()
                .ValidateAsync(user.Id, request.ClientId, null, principal, HttpContext.RequestAborted, workspace))
            return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        if (entry is null && audience == AccountAudience.Public && user.Audience == AccountAudience.Public &&
            PublicRegistrationController.EnabledFor(HttpContext.RequestServices.GetRequiredService<IConfiguration>(), request.ClientId) &&
            Request.Cookies.TryGetValue(PublicRegistrationController.ResultCookie, out var receipt))
        {
            var result = ReadRegistrationResult(receipt);
            if (result is not null && result.Subject == user.Id && result.ClientId == request.ClientId &&
                result.Nonce == request.Nonce && request.State is { } requestState &&
                result.StateHash == PublicRegistrationController.HashState(requestState) &&
                await admission.AllowsRegistrationAsync(result.ClientId, HttpContext.RequestAborted) &&
                await HttpContext.RequestServices.GetRequiredService<PublicRegistrationService>()
                    .TryIssueResultAsync(result.Challenge, HttpContext.RequestAborted))
            {
                ((ClaimsIdentity)principal.Identity!).AddClaim(
                    new Claim(PandaAuthPublicRegistration.ResultClaim, result.Challenge.ToString("N")));
                Response.Cookies.Delete(PublicRegistrationController.ResultCookie, new CookieOptions
                {
                    Path = Request.PathBase.Add("/connect/authorize").Value,
                    Secure = Request.IsHttps, HttpOnly = true, SameSite = SameSiteMode.Lax,
                });
            }
        }

        // P0：内部生态客户端 ConsentType=Implicit，自动同意；交互式授权确认页属 Phase 1。
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [HttpPost("token")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法解析 OIDC Token 请求。");

        var native = HttpContext.RequestServices.GetService<NativeLoginRoute.Settings>();
        var configuration = HttpContext.RequestServices.GetService<IConfiguration>();
        var dedicated = native?.DedicatedResource is { } registered && registered.ClientId == request.ClientId ? registered : null;
        if ((dedicated is not null || NativeResourceClient.IsConfiguredClient(configuration, request.ClientId))
            && (dedicated is null || configuration is null || !dedicated.IsCurrent(configuration) || !request.IsAuthorizationCodeGrantType()
                || !NativeLoginRoute.HasPilotRequestOrigin(Request)))
            return InvalidGrant("原生资源客户端只允许使用当前登记的原生授权码换码。");

        var isPilotClient = native?.PilotSubjects is not null
            && string.Equals(request.ClientId, native.ClientId, StringComparison.Ordinal);
        if (isPilotClient && (!request.IsAuthorizationCodeGrantType() || !NativeLoginRoute.HasPilotRequestOrigin(Request)))
            return InvalidGrant("试点客户端只允许使用原生授权码换码。");

        if (request.IsClientCredentialsGrantType())
        {
            if (request.GetScopes().Any(IsNativeOnlyScope)) return InvalidNativeScope();
            if (request.HasScope(HostedOperationProofApi.ServiceScope) &&
                !HostedOperationServiceChannel.Allows(HttpContext, configuration, request.ClientId))
                return InvalidGrant("操作核销服务当前不可用。");

            // 服务间调用：仅授予客户端身份，不涉及终端用户。
            var clientIdentity = new ClaimsIdentity(
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            clientIdentity.AddClaim(new Claim(Claims.Subject, request.ClientId!));
            clientIdentity.AddClaim(new Claim(Claims.Name, request.ClientId!));
            clientIdentity.AddClaim(new Claim(Claims.ClientId, request.ClientId!));
            // 控制面契约：client_credentials 永远是机器主体，绝不冒充人类审批身份。
            clientIdentity.AddClaim(new Claim(PandaAuthClaims.SubjectType, PandaAuthClaims.SubjectTypes.Machine));
            clientIdentity.SetScopes(request.GetScopes());
            // audience 来自 scope 实体的资源绑定（fleet.* → fleet-api、mgmt.* → panda-mgmt-api），
            // 不在控制器里硬编码资源名——新 scope 绑定资源后令牌自动携带对应 audience。
            clientIdentity.SetResources(await scopeManager.ListResourcesAsync(request.GetScopes(), HttpContext.RequestAborted).ToListAsync(HttpContext.RequestAborted));

            var clientPrincipal = new ClaimsPrincipal(clientIdentity);
            clientPrincipal.SetDestinations(static _ => [Destinations.AccessToken]);

            return SignIn(clientPrincipal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        // 授权码 / 刷新令牌：从票据中恢复用户并校验账号状态（冻结/注销立即失效）。
        var authResult = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (!authResult.Succeeded ||
            !FleetHumanPrincipalClaims.TryReadAuthenticationTime(authResult.Principal, Claims.AuthenticationTime, out _))
        {
            return InvalidGrant("授权票据缺少有效的原始认证时间。");
        }
        var userId = authResult.Principal?.GetClaim(Claims.Subject);
        if (string.IsNullOrEmpty(userId))
        {
            return InvalidGrant("授权票据无效或已过期。");
        }

        var user = await userManager.FindByIdAsync(userId);
        var publicSso = signInManager.UsesPublicSso(request.ClientId);
        if (user is null || user.Status != UserStatus.Active || !AccountSecurityVersion.Matches(authResult.Principal, user, publicSso))
        {
            return InvalidGrant("账号不存在或已被冻结。");
        }

        var admission = HttpContext.RequestServices.GetRequiredService<AccountAdmission>();
        var audience = await admission.ResolveAsync(request.ClientId, HttpContext.RequestAborted);
        var workspace = ApplicationGrantValidation.IdentityTicket(authResult.Principal);
        var independent = workspace || ApplicationGrantValidation.UsesIndependentAdmission(configuration, request.ClientId);
        if (publicSso && (audience != AccountAudience.Public || independent || tenantContextAccessor.Current is not null))
            return InvalidGrant("公众会话准入已变更。");
        if (request.ClientId == OrganizationClient.Id &&
            (!request.IsAuthorizationCodeGrantType() || request.RedirectUri != OrganizationClient.Callback ||
             !signInManager.AccountSsoEnabled || audience != AccountAudience.Public || tenantContextAccessor.Current is not null ||
             !OrganizationClient.HasPublicIdentity(authResult.Principal!)))
            return InvalidGrant("组织中心的登录条件已变更，请重新登录。");
        if (audience is null || !admission.Allows(user, independent ? AccountAudience.Public : audience)
            || (independent && (audience != AccountAudience.Platform || tenantContextAccessor.Current is not null
                || authResult.Principal!.HasClaim(c => c.Type == AccountAdmission.PlatformAccessVersionClaim)))
            || !AccountEmailLogin.Satisfied(configuration, request.ClientId, authResult.Principal, user, workspace)
            || (authResult.Principal!.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") && audience != AccountAudience.Public)
            || (!independent && audience == AccountAudience.Platform && !AccountAdmission.MatchesPlatformVersion(user, authResult.Principal)))
            return InvalidGrant("账号不适用于此客户端。");

        var passwordPolicy = authResult.Principal!.FindAll(NativeLoginRoute.PasswordOnlyPolicyRevisionClaim).ToArray();
        if (passwordPolicy.Length != 0)
        {
            var policy = HttpContext.RequestServices.GetService<TenantTotpPolicyService>();
            if (!request.IsAuthorizationCodeGrantType() || passwordPolicy.Length != 1 || !user.EmailConfirmed
                || !long.TryParse(passwordPolicy[0].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var revision)
                || policy is null
                || await policy.StateForAsync(user.Id, HttpContext.RequestAborted) != (TenantTotpMode.Disabled, revision))
                return InvalidGrant("租户登录策略已变更，请重新登录。");
        }

        var requiresPilotAdmission = isPilotClient || dedicated?.RequirePilotSubjectAdmission is true;
        if ((requiresPilotAdmission && (configuration is null || !native!.AllowsSubject(user.Id, configuration)))
            || (isPilotClient && !authResult.Principal!.HasScope(PandeskCustomerRead.Scope)))
            return InvalidGrant("授权票据无效或已过期。");

        var principal = await CreatePrincipalAsync(user, authResult.Principal!.GetScopes(), authResult.Principal,
            Claims.AuthenticationTime, audience.Value, independent, workspace, request.ClientId);
        if (!await HttpContext.RequestServices.GetRequiredService<ApplicationGrantValidation>()
                .ValidateAsync(user.Id, request.ClientId, authResult.Principal, principal, HttpContext.RequestAborted))
            return InvalidGrant("应用授权已变更，请重新登录。");
        if (request.IsAuthorizationCodeGrantType() && audience == AccountAudience.Public && user.Audience == AccountAudience.Public &&
            authResult.Principal.GetClaim(PandaAuthPublicRegistration.ResultClaim) is { } registrationResult &&
            Guid.TryParseExact(registrationResult, "N", out _))
            HttpContext.Items[typeof(PublicRegistrationIdentityTokenHandler)] = registrationResult;

        var resource = ConfiguredNativeResource;
        if (NativeLoginRoute.HasInvalidPandeskResources(principal)
            || (principal.GetScopes().Any(IsNativeOnlyScope) && !request.IsAuthorizationCodeGrantType())
            || (dedicated is not null && (!dedicated.Allows(principal)
                || authResult.Principal!.GetClaim(NativeResourceClient.RevisionClaim) != dedicated.Revision))
            || (resource is not null && principal.HasScope(resource.Scope)
                && (resource.HasInvalidAudience(principal)
                    || !await CanExchangeNativeResourceAsync(native, request.ClientId, resource.Scope, dedicated))))
            return InvalidNativeScope();
        if (requiresPilotAdmission) NativeLoginRoute.SetPilotRevision(principal, native!.PilotRevision!);
        dedicated?.Mark(principal);
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private PublicRegistrationResult? ReadRegistrationResult(string receipt)
    {
        try
        {
            var protector = HttpContext.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector(PublicRegistrationController.ResultPurpose).ToTimeLimitedDataProtector();
            return JsonSerializer.Deserialize<PublicRegistrationResult>(protector.Unprotect(receipt));
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private IActionResult ChallengeLogin(OpenIddictRequest request, AccountAudience audience)
    {
        var returnUrl = BuildAuthenticationRedirectUri(request);
        if (ApplicationGrantValidation.IdentityCallback(HttpContext.RequestServices.GetService<IConfiguration>(), request) ||
            AccountEmailLogin.Required(HttpContext.RequestServices.GetService<IConfiguration>(), request.ClientId))
        {
            var token = EmailLoginContinuation.Issue(HttpContext, returnUrl, audience, request.ClientId!);
            return LocalRedirect(Request.PathBase + "/account/login" + QueryString.Create("continuation", token));
        }
        if (audience == AccountAudience.Public &&
            AccountAdmission.IsUnified(HttpContext.RequestServices.GetService<IConfiguration>()))
        {
            var continuation = PublicLoginContinuation.Issue(HttpContext, returnUrl);
            return LocalRedirect(Request.PathBase + "/account/login" + QueryString.Create("continuation", continuation));
        }

        return Challenge(new AuthenticationProperties { RedirectUri = returnUrl }, LoginSessionService.SchemeFor(audience));
    }

    private NativeLoginRoute.ApiResource? ConfiguredNativeResource =>
        HttpContext.RequestServices.GetService<NativeLoginRoute.ApiResource>();

    private bool IsNativeOnlyScope(string scope) =>
        scope == PandeskCustomerRead.Scope || scope == ConfiguredNativeResource?.Scope;

    private async Task<bool> CanExchangeNativeResourceAsync(NativeLoginRoute.Settings? native, string? clientId, string scope,
        NativeResourceClient? dedicated)
    {
        var enrolledScope = (dedicated?.Resource ?? native?.ResourceAccess)?.Scope;
        if (clientId is null || clientId != (dedicated?.ClientId ?? native?.ClientId) || scope != enrolledScope)
            return false;

        var applications = HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>();
        var ct = HttpContext.RequestAborted;
        var application = await applications.FindByClientIdAsync(clientId, ct);
        return application is not null
            && await applications.HasClientTypeAsync(application, ClientTypes.Public, ct)
            && await applications.HasRequirementAsync(application, Requirements.Features.ProofKeyForCodeExchange, ct)
            && await applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + scope, ct)
            && (dedicated is null || !await applications.HasPermissionAsync(application,
                Permissions.Prefixes.Scope + PandeskCustomerRead.Scope, ct));
    }

    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("userinfo")]
    [HttpPost("userinfo")]
    [Produces("application/json")]
    public async Task<IActionResult> Userinfo()
    {
        Response.Headers.CacheControl = "no-store";
        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result is not { Succeeded: true } || result.Principal is null)
        {
            return Challenge(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var principal = result.Principal;
        var subjects = principal.FindAll(Claims.Subject).ToArray();
        var subjectTypes = principal.FindAll(PandaAuthClaims.SubjectType).ToArray();
        if (subjects.Length != 1 || string.IsNullOrWhiteSpace(subjects[0].Value) ||
            subjectTypes.Length > 1 ||
            (subjectTypes.Length == 1 && subjectTypes[0].Value != PandaAuthClaims.SubjectTypes.Human))
        {
            return UserinfoError(Errors.InvalidToken);
        }
        if (!principal.HasScope(Scopes.OpenId))
        {
            return UserinfoError(Errors.InsufficientScope);
        }
        // Token validation authenticates the bearer; current account state is a
        // separate check. Standard claims remain bounded by the issued token.
        var user = await userManager.FindByIdAsync(subjects[0].Value);
        if (user is null || user.Status != UserStatus.Active)
        {
            return UserinfoError(Errors.InvalidToken);
        }
        var presenters = principal.GetPresenters();
        var publicSso = presenters is [var client] && signInManager.UsesPublicSso(client);
        var config = HttpContext.RequestServices.GetService<IConfiguration>();
        var independent = presenters.Length == 1 &&
            ApplicationGrantValidation.UsesIndependentAdmission(config, presenters[0]);
        if ((independent || principal.HasClaim(c => c.Type == ApplicationGrantValidation.VersionClaim)) &&
            (!AccountSecurityVersion.Matches(principal, user) ||
             !await HttpContext.RequestServices.GetRequiredService<AccountAdmission>()
                 .AllowsTokenAsync(user, principal, HttpContext.RequestAborted)))
            return UserinfoError(Errors.InvalidToken);
        if (presenters.Contains(FirstPartyClients.CloudConsoleWeb, StringComparer.Ordinal) &&
            AccountEmailLogin.Required(config, FirstPartyClients.CloudConsoleWeb))
        {
            if (presenters.Length != 1 || (!independent && user.Audience != AccountAudience.Platform) ||
                !user.EmailConfirmed || user.EmailActivationPending || !AccountSecurityVersion.Matches(principal, user) ||
                (!independent && !AccountAdmission.MatchesPlatformVersion(user, principal)))
                return UserinfoError(Errors.InvalidToken);
            // Do not refresh the Console's role set from a stale access token.
            var issuedRoles = principal.FindAll(Claims.Role).Select(c => c.Value).ToArray();
            if (issuedRoles.Length > 0 &&
                issuedRoles.Except(await userManager.GetRolesAsync(user), StringComparer.Ordinal).Any())
                return UserinfoError(Errors.InvalidToken);
        }
        if (presenters.Contains(OrganizationClient.Id, StringComparer.Ordinal) &&
            (presenters.Length != 1 || !signInManager.AccountSsoEnabled || tenantContextAccessor.Current is not null ||
             !OrganizationClient.HasPublicIdentity(principal) || subjectTypes.Length != 1 ||
             !AccountSecurityVersion.Matches(principal, user) ||
             !user.EmailConfirmed || user.EmailActivationPending || (user.LockoutEnabled && user.LockoutEnd > clock.GetUtcNow())))
            return UserinfoError(Errors.InvalidToken);
        var currentEmailClient = presenters.Any(presenter =>
            IncludesClient(config?["Profile:CurrentVerifiedEmailClients"], presenter));
        if ((currentEmailClient || presenters.Contains(FirstPartyClients.OasisWeb, StringComparer.Ordinal))
            && (presenters.Length != 1 || !AccountSecurityVersion.Matches(principal, user, publicSso)))
            return UserinfoError(Errors.InvalidToken);
        var response = new Dictionary<string, object?>
        {
            [Claims.Subject] = subjects[0].Value,
        };

        var business = true;
        if (independent)
        {
            var grants = HttpContext.RequestServices.GetRequiredService<ApplicationGrantValidation>();
            if (grants.UsesShell(presenters[0]))
            {
                var access = await grants.ShellAsync(user.Id, principal, HttpContext.RequestAborted);
                if (!access.Any) return UserinfoError(Errors.InvalidToken);
                business = access.Business > 0;
                response["account_business_access"] = business;
                response["account_identity_access"] = access.Identity > 0;
            }
        }

        if (presenters.Length == 1 && presenters[0] == FirstPartyClients.CloudConsoleWeb &&
            !independent && tenantContextAccessor.Current is null && subjectTypes.Length == 1 &&
            AccountEmailLogin.Required(config, FirstPartyClients.CloudConsoleWeb) &&
            (!user.LockoutEnabled || user.LockoutEnd is null || user.LockoutEnd <= clock.GetUtcNow()))
        {
            if (config?.GetValue<bool>(OrganizationOperator.RegisteredProof) == true)
                await OrganizationOperator.ProjectRegisteredAsync(principal, clock.GetUtcNow(), response,
                    HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>(), HttpContext.RequestAborted);
            else if (config?.GetValue<bool>(OrganizationOperator.Enabled) == true &&
                HttpContext.RequestServices.GetService<IHostEnvironment>()?.IsDevelopment() == true)
                OrganizationOperator.Project(principal, clock.GetUtcNow(), response);
        }

        // A positive, short-lived fact for the platform BFF only. This carries no business grant.
        if (business && presenters.Length == 1 && presenters[0] == "panda-account-admin-web" &&
            tenantContextAccessor.Current is null && subjectTypes.Length == 1 &&
            (independent || (user.Audience == AccountAudience.Platform && AccountAdmission.MatchesPlatformVersion(user, principal))) &&
            !principal.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") && AccountSecurityVersion.Matches(principal, user) &&
            (!user.LockoutEnabled || user.LockoutEnd is null || user.LockoutEnd <= clock.GetUtcNow()) &&
            principal.FindAll(MfaClaimTypes.VerifiedAt).Count() == 1 &&
            RecentMfaRequirement.HasValidMfa(principal, clock.GetUtcNow(), TimeSpan.FromMinutes(10)))
            response["provisioning_mfa"] = true;

        var name = principal.GetClaim(Claims.Name);
        if (config?.GetValue<bool>(SuppressLegacyNameKey) != true && principal.HasScope(Scopes.Profile) && !string.IsNullOrEmpty(name))
        {
            response[Claims.Name] = name;
        }

        if (principal.HasScope(Scopes.Email))
        {
            var email = currentEmailClient
                ? (user.EmailConfirmed ? user.Email : null)
                : principal.GetClaim(Claims.Email);
            if (!string.IsNullOrEmpty(email))
            {
                response[Claims.Email] = email;
                if (currentEmailClient) response[Claims.EmailVerified] = true;
            }
        }

        // Optional, request-time preference. Never project the value from a token or a tenant profile.
        const string locale = JwtRegisteredClaimNames.Locale;
        if (business && principal.HasScope(locale) && presenters.Length == 1 &&
            presenters[0] is AccountEmailLogin.BambooWeb or AccountEmailLogin.OasisSharedWeb &&
            config?.GetValue<bool>("Profile:AccountLanguageEnabled") == true &&
            IncludesClient(config["Profile:AccountLanguageClients"], presenters[0]) &&
            tenantContextAccessor.Current is null && subjectTypes.Length == 1 &&
            user is { Audience: AccountAudience.Public, EmailConfirmed: true, EmailActivationPending: false } &&
            principal.FindAll(AccountAdmission.PublicLoginContextClaim).ToArray() is [{ Value: "true" }] &&
            AccountSecurityVersion.Matches(principal, user, publicSso) &&
            (!user.LockoutEnabled || user.LockoutEnd is null || user.LockoutEnd <= clock.GetUtcNow()) &&
            HttpContext.RequestServices.GetService<SelfProfileService>() is { } profiles)
        {
            try
            {
                var language = await profiles.ReadLanguageAsync(user.Id, HttpContext.RequestAborted);
                if (language is "zh-CN" or "en") response[locale] = language;
            }
            catch (Exception e) when (e is ProfileOperationException or System.Data.Common.DbException or TimeoutException)
            {
                // No fallback to a stale value. The product can still use its browser language.
            }
        }

        if (principal.HasScope(Scopes.Profile) && presenters.Length == 1)
        {
            var presenter = presenters[0];
            if (IncludesClient(config?["Profile:AccountPresentationClients"], presenter))
            {
                var displayName = await userManager.GetDisplayNameAsync(user.Id, HttpContext.RequestAborted);
                response[PandaAuthClaims.DisplayName] = displayName;
                if (displayName is not null && IncludesClient(config?["Profile:LegacyNicknameClients"], presenter))
                    response[PandaAuthClaims.Nickname] = displayName;
            }
        }

        // 角色只在客户端显式申请 roles scope 时披露：CreatePrincipalAsync 会把用户全部角色写入
        // 令牌主体，若无条件回显，任何持 Access Token 的客户端都能读到角色，超出最小披露。
        if (principal.HasScope(Scopes.Roles))
        {
            var roles = principal.FindAll(Claims.Role).Select(claim => claim.Value).ToArray();
            if (roles.Length > 0)
            {
                response[Claims.Role] = roles;
            }
        }

        return Ok(response);
    }

    [HttpGet("logout")]
    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        var scheme = LoginSessionService.Scheme;
        string? hintedSid = null;
        if (HttpContext.GetOpenIddictServerRequest() is { } request)
        {
            var protocol = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            if (protocol.Succeeded && protocol.Principal?.GetClaim(Claims.Subject) is { Length: > 0 } subject)
            {
                var account = await userManager.FindByIdAsync(subject);
                if (protocol.Principal.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") ||
                    account is { Audience: AccountAudience.Public })
                    scheme = LoginSessionService.PublicScheme;
                hintedSid = protocol.Principal.FindFirstValue(PandaAuthClaims.SsoSessionId);
            }
            else if (string.IsNullOrEmpty(request.IdTokenHint) &&
                     !string.IsNullOrEmpty(request.PostLogoutRedirectUri) &&
                     await HttpContext.RequestServices.GetRequiredService<AccountAdmission>()
                         .ResolveAsync(request.ClientId, HttpContext.RequestAborted) == AccountAudience.Public)
            {
                // OpenIddict has validated the client's registered end-session redirect.
                scheme = LoginSessionService.PublicScheme;
            }

            if (scheme == LoginSessionService.PublicScheme && signInManager.UsesPublicSso(request.ClientId) &&
                (hintedSid is null || protocol.Principal?.GetAudiences() is [var recipient] && recipient == request.ClientId))
                scheme = PublicSso.Scheme;

            if (Guid.TryParseExact(hintedSid, "N", out _) &&
                HttpContext.RequestServices.GetRequiredService<IConfiguration>()
                    .GetValue<bool>(PandaAuthSessionApi.SharedLogoutEnabled))
            {
                await HttpContext.RequestServices.GetRequiredService<PandaAuth.Server.Features.SessionState.SessionRevocationService>()
                    .RevokeAsync(PandaAuthSessionApi.SsoPartition, hintedSid!, HttpContext.RequestAborted);
                // A redirect alone does not prove that shared logout was enabled.
                if (HttpMethods.IsPost(Request.Method) && (scheme == PublicSso.Scheme || request.ClientId == "panda-account-admin-web" ||
                    (request.ClientId is OrganizationClient.Id or AccountEmailLogin.BambooWeb or AccountEmailLogin.OasisSharedWeb or
                        FirstPartyClients.CloudConsoleWeb or FirstPartyClients.PandamadeAdmin &&
                     signInManager.AccountSsoEnabled &&
                     AccountEmailLogin.Required(HttpContext.RequestServices.GetService<IConfiguration>(), request.ClientId))))
                    Response.Headers["X-Panda-Sso-Revoked"] = "1";
            }
        }

        var session = await HttpContext.AuthenticateAsync(scheme);
        if (session.Succeeded && (hintedSid is null ||
            session.Principal?.FindFirstValue(PandaAuthClaims.SsoSessionId) == hintedSid))
        {
            await signInManager.SignOutAsync(HttpContext, scheme);
        }

        if (signInManager.AccountSsoEnabled && Guid.TryParseExact(hintedSid, "N", out _))
        {
            var other = scheme == LoginSessionService.PublicScheme ? LoginSessionService.Scheme : LoginSessionService.PublicScheme;
            var alternate = await HttpContext.AuthenticateAsync(other);
            if (alternate.Succeeded && alternate.Principal!.FindFirstValue(PandaAuthClaims.SsoSessionId) == hintedSid)
                await HttpContext.SignOutAsync(other);
        }

        if (LoginSessionService.IsPublic(scheme) && !signInManager.AccountSsoEnabled)
            return SignOut(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        // 登出兜底清理 MFA 会话残留：pending 挑战 cookie（5 分钟 TTL 内可凭验证码重入完成登录）
        // 与遗留重配置 cookie 若不清除，登出后的共享设备仍能继续第二因子/重配置流程；
        // end-session 是协议层登出，同样不允许留下任何可续写的本地会话。
        challenges?.Clear(HttpContext);
        if (await HttpContext.AuthenticateAsync(LoginSessionService.ReconfigurationScheme) is { Succeeded: true })
        {
            await signInManager.SignOutReconfigurationAsync(HttpContext);
        }

        return SignOut(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // internal 而非 private：签发给 AT 的声明集合属对外契约（角色受 roles scope 约束），需要可测。
    internal async Task<ClaimsPrincipal> CreatePrincipalAsync(PandaUser user, ImmutableArray<string> scopes,
        ClaimsPrincipal? mfaSource = null, string authenticationTimeClaim = LoginSessionService.AuthenticatedAtClaim,
        AccountAudience? audience = null, bool independent = false, bool workspace = false, string? client = null)
    {
        var context = audience ?? user.Audience;
        // Callers select only the validated login-cookie or OpenIddict-ticket claim, explicitly.
        if (!AccountSecurityVersion.Matches(mfaSource, user, signInManager.UsesPublicSso(client)))
            throw new InvalidOperationException("Account security version changed or is missing.");
        var identity = new ClaimsIdentity(
            TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);

        identity.AddClaim(new Claim(Claims.Subject, user.Id));
        if (mfaSource?.HasClaim(AccountEmailLogin.Evidence, "true") == true)
            identity.AddClaim(new Claim(AccountEmailLogin.Evidence, "true"));
        if (context == AccountAudience.Public)
            identity.AddClaim(new Claim(AccountAdmission.PublicLoginContextClaim, "true", ClaimValueTypes.Boolean));
        else if (!independent)
            identity.AddClaim(AccountAdmission.PlatformVersionClaim(user));
        identity.AddClaim(new Claim(PandaAuthClaims.SecurityVersion,
            mfaSource!.FindFirstValue(PandaAuthClaims.SecurityVersion)!));
        // Keep the legacy human claim during consumer migration. Protocol identity is always sub.
        if (HttpContext.RequestServices?.GetService<IConfiguration>()?.GetValue<bool>(SuppressLegacyNameKey) != true)
            identity.AddClaim(new Claim(Claims.Name, user.UserName ?? user.Id));
        // 人类主体事实（subject_type=human + 标准 auth_time 整秒）经 FleetHumanPrincipalClaims 从
        // 受信登录凭据继承；缺失/畸形/重复即抛出（上层转 invalid grant），绝不回退合成 "now"。
        identity.AddClaims(FleetHumanPrincipalClaims.Build(mfaSource, authenticationTimeClaim));
        var sessionIds = mfaSource?.FindAll(PandaAuthClaims.SsoSessionId).ToArray() ?? [];
        if (sessionIds.Length > 0)
        {
            if (sessionIds.Length != 1 || !Guid.TryParseExact(sessionIds[0].Value, "N", out _))
                throw new InvalidOperationException("Invalid login session identity.");
            identity.AddClaim(new Claim(PandaAuthClaims.SsoSessionId, sessionIds[0].Value));
        }

        if (tenantContextAccessor.Current is { } tenant)
        {
            identity.AddClaim(new Claim(PandaAuthClaims.TenantId, tenant.TenantId.Value));
            identity.AddClaim(new Claim(PandaAuthClaims.TenantHost, tenant.CanonicalHost));
        }

        // MFA 事实只从已验签的 IDP Cookie 或 OpenIddict 票据继承，绝不读取客户端参数。
        var strictMfa = client == OrganizationClient.Id || (client == FirstPartyClients.CloudConsoleWeb &&
            (HttpContext.RequestServices?.GetService<IConfiguration>()?.GetValue<bool>(OrganizationOperator.RegisteredProof) == true ||
             (HttpContext.RequestServices?.GetService<IConfiguration>()?.GetValue<bool>(OrganizationOperator.Enabled) == true &&
              HttpContext.RequestServices.GetService<IHostEnvironment>()?.IsDevelopment() == true)));
        if ((!strictMfa || (mfaSource?.FindAll(MfaClaimTypes.Method).Count() == 1 &&
                mfaSource.FindAll(MfaClaimTypes.VerifiedAt).Count() == 1)) &&
            mfaSource?.FindFirst(MfaClaimTypes.Method)?.Value is { Length: > 0 } method &&
            mfaSource.FindFirst(MfaClaimTypes.VerifiedAt)?.Value is { Length: > 0 } verifiedAt)
        {
            identity.AddClaim(new Claim(MfaClaimTypes.Method, method));
            identity.AddClaim(new Claim(MfaClaimTypes.VerifiedAt, verifiedAt));
        }

        // email 只在已确认时写入令牌（纵深）：授权端已有确认门，但本方法也被刷新令牌等
        // 重建主体的路径复用——门之外的任何调用路径都不应把未确认 email 投进令牌。
        if (scopes.Contains(Scopes.Email) && user.EmailConfirmed && !string.IsNullOrEmpty(user.Email))
        {
            identity.AddClaim(new Claim(Claims.Email, user.Email));
            if (context == AccountAudience.Public)
                identity.AddClaim(new Claim(Claims.EmailVerified, "true", ClaimValueTypes.Boolean));
        }

        // 角色写入 Access Token 受 roles scope 约束（最小披露）：AT 只交给自身受众，但无条件携带角色
        // 会让**未申请该 scope** 的客户端也从内省结果读到角色。
        // **契约**：资源服务器若需从 AT 读取角色，其客户端必须申请 `roles` scope。
        // 工作区内消费方（panda-auth-me、Server 的 DemoClient）均已申请，故行为不变。
        //
        // 另注：本服务签发的 AT 是**加密的 JWE**（OpenIddict 注册了加密密钥），载荷不可直接解码；
        // 资源服务器应经 `/connect/introspect` 读取声明（需授予该客户端内省权限），而不是解 JWT。
        if (workspace && scopes.Contains(Scopes.Roles) && scopes.Contains(PandaAuthAdminApi.Scope) &&
            (await userManager.GetRolesAsync(user)).Contains(PandaAuthRoles.Admin, StringComparer.OrdinalIgnoreCase))
            identity.AddClaim(new Claim(Claims.Role, PandaAuthRoles.Admin));
        // Independent Console admission is not an identity-admin or arbitrary platform claim grant.
        if (independent && client == FirstPartyClients.CloudConsoleWeb && scopes.Contains(Scopes.Roles) &&
            (await userManager.GetRolesAsync(user)).Contains("cloud-admin", StringComparer.Ordinal))
            identity.AddClaim(new Claim(Claims.Role, "cloud-admin"));
        if (context == AccountAudience.Platform && !independent)
        {
            if (scopes.Contains(Scopes.Roles))
            {
                var roles = await userManager.GetRolesAsync(user);
                identity.AddClaims(roles.Select(role => new Claim(Claims.Role, role)));
            }

            identity.AddClaims(await claimsPolicy.GetClaimsAsync(user, scopes.ToHashSet(StringComparer.Ordinal)));
        }

        identity.SetScopes(scopes);
        // audience 与机器主体同规:scope 实体的 Resources(fleet.* → fleet-api、mgmt.* → panda-mgmt-api)
        // 随令牌投影,资源服务器据此校验受众;缺失会让人类令牌内省结果不含 aud
        // (OpenIddict ID2093「doesn't contain any audience」),资源服务器一律 401。
        identity.SetResources(await scopeManager.ListResourcesAsync(scopes, HttpContext.RequestAborted).ToListAsync(HttpContext.RequestAborted));

        var principal = new ClaimsPrincipal(identity);
        principal.SetDestinations(claim => claim.Type switch
        {
            // auth_time 与 subject_type 是控制面 introspection 契约面：必须随 AT 投影到内省结果。
            Claims.AuthenticationTime or PandaAuthClaims.SubjectType or PandaAuthClaims.SsoSessionId => [Destinations.AccessToken, Destinations.IdentityToken],
            // OIDC clients validate the tenant host from their ID-token identity.
            PandaAuthClaims.TenantId or PandaAuthClaims.TenantHost => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Name when principal.HasScope(Scopes.Profile) => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Email when context == AccountAudience.Public => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.EmailVerified when context == AccountAudience.Public => [Destinations.IdentityToken],
            AccountAdmission.PublicLoginContextClaim => [Destinations.AccessToken, Destinations.IdentityToken],
            MfaClaimTypes.Method or MfaClaimTypes.VerifiedAt when client == OrganizationClient.Id &&
                context == AccountAudience.Public && tenantContextAccessor.Current is null =>
                [Destinations.AccessToken, Destinations.IdentityToken],
            AccountEmailLogin.Evidence => [],
            _ => [Destinations.AccessToken],
        });
        return principal;
    }

    private static bool IncludesClient(string? clients, string presenter)
        => clients?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains(presenter, StringComparer.Ordinal) == true;

    private IActionResult InvalidGrant(string description)
        => Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    private IActionResult InvalidNativeScope()
        => Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidScope,
        }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    private IActionResult UserinfoError(string error)
        => Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The access token cannot be used for userinfo.",
        }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    /// <summary>
    /// max_age 是否要求重新认证。OIDC 语义：认证年龄（now − auth_time）超过 max_age 秒须重认证；
    /// max_age=0 是「任何既有认证都不可复用」的显式写法，恒为真。internal 供单测钉住边界语义。
    /// </summary>
    internal static bool ExceedsMaxAge(long? maxAge, long authenticatedAtSeconds, long nowSeconds)
        => maxAge is { } limit && (limit == 0 || nowSeconds - authenticatedAtSeconds > limit);

    private ForbidResult LoginRequired(string description)
        => Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.LoginRequired,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    // A real interactive login satisfies prompt=login and max_age=0 for this authorization transaction.
    // Remove only those satisfied requirements from the protected local return URL; preserve the rest
    // of the authorization request (state, nonce, PKCE, scopes, redirect URI, and other prompt values).
    private string BuildAuthenticationRedirectUri(OpenIddictRequest request, bool removeRegistrationIntent = false)
    {
        var query = QueryHelpers.ParseQuery(Request.QueryString.Value ?? string.Empty);
        var builder = new QueryBuilder();
        foreach (var (key, values) in query)
        {
            if (removeRegistrationIntent && string.Equals(key, PandaAuthPublicRegistration.IntentParameter, StringComparison.OrdinalIgnoreCase))
                continue;

            if (string.Equals(key, "prompt", StringComparison.OrdinalIgnoreCase) && request.HasPromptValue(PromptValues.Login))
            {
                var prompts = values.SelectMany(value => (value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    .Where(value => !string.Equals(value, PromptValues.Login, StringComparison.Ordinal));
                var remaining = string.Join(' ', prompts);
                if (remaining.Length > 0) builder.Add(key, remaining);
                continue;
            }

            if (string.Equals(key, "max_age", StringComparison.OrdinalIgnoreCase) && request.MaxAge == 0) continue;
            foreach (var value in values) builder.Add(key, value ?? string.Empty);
        }

        return Request.PathBase + Request.Path + builder.ToQueryString();
    }
}
