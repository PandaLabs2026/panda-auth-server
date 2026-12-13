namespace PandaAuth.Server.Features.Account;

/// <summary>Choose presentation URLs only. Login eligibility remains with the existing endpoints.</summary>
public static class BrowserLogin
{
    public static bool IsAccount(HttpRequest request) =>
        request.IsHttps && request.Host.Equals(new HostString("account.pandacloud.cc"));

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
