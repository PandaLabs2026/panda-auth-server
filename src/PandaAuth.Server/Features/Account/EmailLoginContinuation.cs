using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

internal sealed record EmailLoginContinuation(string ReturnUrl, AccountAudience Audience, string ClientId, bool Scoped = false)
{
    internal const string Prefix = "email.";
    internal static bool IsEmail(string? value) => value?.StartsWith(Prefix, StringComparison.Ordinal) == true;

    private static ITimeLimitedDataProtector Protector(HttpContext context) =>
        context.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("PandaAuth.EmailLoginContinuation.v1").ToTimeLimitedDataProtector();

    internal static string Issue(HttpContext context, string returnUrl, AccountAudience audience, string clientId) =>
        Prefix + Protector(context).Protect(JsonSerializer.Serialize(new EmailLoginContinuation(returnUrl, audience, clientId,
            PublicSso.Includes(context.RequestServices.GetService<IConfiguration>(), clientId))),
            TimeSpan.FromMinutes(20));

    internal static EmailLoginContinuation? Read(HttpContext context, string token)
    {
        if (!IsEmail(token)) return null;
        try
        {
            var flow = JsonSerializer.Deserialize<EmailLoginContinuation>(Protector(context).Unprotect(token[Prefix.Length..]));
            var config = context.RequestServices.GetService<IConfiguration>();
            return flow is not null && flow.Scoped == PublicSso.Includes(config, flow.ClientId) &&
                (!flow.Scoped || flow.Audience == AccountAudience.Public) && (AccountEmailLogin.Required(config, flow.ClientId) ||
                (flow.Audience == AccountAudience.Public && ApplicationGrantValidation.IdentityEnabled(config, flow.ClientId)))
                ? flow : null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            return null;
        }
    }
}
