using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace PandaAuth.Server.Features.Account;

/// <summary>Resumes the exact public authorization request validated by OpenIddict.</summary>
internal static class PublicLoginContinuation
{
    private static ITimeLimitedDataProtector Protector(HttpContext context) =>
        context.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("PandaAuth.PublicLoginContinuation.v1").ToTimeLimitedDataProtector();

    internal static string Issue(HttpContext context, string returnUrl) =>
        Protector(context).Protect(returnUrl, TimeSpan.FromMinutes(20));

    internal static string? Read(HttpContext context, string token)
    {
        try
        {
            return Protector(context).Unprotect(token);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
