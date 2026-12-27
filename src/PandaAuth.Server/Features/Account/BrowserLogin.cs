using Microsoft.AspNetCore.Mvc;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

/// <summary>Choose presentation URLs only. Login eligibility remains with the existing endpoints.</summary>
public static class BrowserLogin
{
    public static bool IsAccount(HttpRequest request) =>
        request.IsHttps && request.Host.Equals(new HostString("account.pandacloud.cc"));

    // Keep challenge state local. Only the final landing may leave the issuer,
    // and its destination is fixed independently of request data.
    internal static IActionResult Complete(Controller controller, string? returnUrl)
    {
        if (AccountEntryFlow.Current(controller.HttpContext) is { Ticket: not null } entry)
            return controller.LocalRedirect(entry.ReturnUrl);
        var local = controller.Url.IsLocalUrl(returnUrl) ? returnUrl! : "/me/";
        if (local is "/me" or "/me/" or "/public/me" or "/public/me/")
        {
            if (controller.Request.Host.Host.Equals("auth.pandacloud.cc", StringComparison.OrdinalIgnoreCase))
                return controller.Redirect("https://account.pandacloud.cc/me/");
            return controller.LocalRedirect("/me/");
        }
        return controller.LocalRedirect(local);
    }

    // A direct link carries no verified client. Never infer it from flow or returnUrl.
    internal static bool RequiresAccountEmail(HttpRequest request, IConfiguration? config) =>
        IsAccount(request) && AccountEmailLogin.Required(config, "panda-account-web") &&
        AccountEmailLogin.Required(config, "panda-account-admin-web");

    // The ingress hint selects a link only. It never grants access to public recovery.
    public static string RecoveryPath(HttpRequest request, bool publicRoute)
    {
        if (IsAccount(request) && request.Headers["X-Panda-Recovery-Page"] == "enabled" &&
            (publicRoute || AccountAdmission.IsUnified(request.HttpContext.RequestServices.GetService<IConfiguration>())))
            return "/forgot-password";
        return publicRoute ? "/account/public/forgot-password" : "/account/forgot-password";
    }

    // Carry the opaque transaction through recovery. Only AccountController may
    // unprotect it and decide whether the original authorization can resume.
    public static string? RecoveryReturn(HttpRequest request, string? continuation, string? returnUrl)
        => IsEmailToken(continuation) ? PathFor(request) + "?continuation=" + continuation : returnUrl;

    public static bool IsRecoveryLogin(HttpRequest request, string? target)
    {
        var prefix = PathFor(request) + "?continuation=";
        return target is not null && target.StartsWith(prefix, StringComparison.Ordinal) &&
            IsEmailToken(target[prefix.Length..]);
    }

    private static bool IsEmailToken(string? token) =>
        token is not null && EmailLoginContinuation.IsEmail(token) && token.Length > EmailLoginContinuation.Prefix.Length &&
        token[EmailLoginContinuation.Prefix.Length..].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    public static string RecoveryLogin(HttpRequest request, bool publicRoute, string? target)
        => IsRecoveryLogin(request, target) ? target! : PathFor(request, publicRoute, returnUrl: target);

    public static string PathFor(HttpRequest request, bool publicRoute = false, bool email = false,
        string? returnUrl = null)
    {
        var path = publicRoute ? "/account/public/login" : "/account/login";
        var query = QueryString.Empty;
        if (IsAccount(request))
        {
            path = "/login";
            if (publicRoute || email)
            {
                var flow = publicRoute ? (email ? "public-email" : "public") : "email";
                query = QueryString.Create("flow", flow);
            }
        }
        else if (email)
            path += "/email";
        if (!string.IsNullOrEmpty(returnUrl))
            query = query.Add("returnUrl", returnUrl);
        return path + query.ToUriComponent();
    }
}
