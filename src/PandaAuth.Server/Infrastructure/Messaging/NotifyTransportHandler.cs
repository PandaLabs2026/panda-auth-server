using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using PandaAuth.Server.Configuration;

namespace PandaAuth.Server.Infrastructure.Messaging;

/// <summary>
/// Builds the HTTP handler for the notify gateway: optional producer client
/// certificate plus optional custom server CA. The gateway runs with a private
/// CA in production, so system trust alone is not enough.
/// </summary>
public static class NotifyTransportHandler
{
    internal static void ValidatePublicPair(EmailOptions options, bool production, string issuer)
    {
        if (!production || (issuer != ApplicationGrantAuditCommand.Issuer && issuer + "/" != ApplicationGrantAuditCommand.Issuer) ||
            !options.Transport.Equals("Notify", StringComparison.OrdinalIgnoreCase) ||
            options.NotifyProducer != "panda-auth-server" || string.IsNullOrWhiteSpace(options.NotifyTenantId) ||
            options.NotifyTenantId.Equals("account-test", StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrWhiteSpace(options.NotifyTokenFile) || string.IsNullOrWhiteSpace(options.NotifyClientCertificateFile) ||
            string.IsNullOrWhiteSpace(options.NotifyServerCaFile) ||
            NotifyEmailSender.ResolveUrls(options).Any(url =>
                !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                uri.UserInfo.Length + uri.Fragment.Length + uri.Query.Length != 0 || uri.AbsolutePath != "/"))
            throw new InvalidOperationException("Notification delivery requires the public Auth and private Notify pair.");
    }

    public static HttpClientHandler Create(EmailOptions options)
    {
        var handler = new HttpClientHandler();
        if (!string.IsNullOrWhiteSpace(options.NotifyClientCertificateFile))
        {
            var password = string.IsNullOrWhiteSpace(options.NotifyClientCertificatePasswordFile)
                ? null
                : File.ReadAllText(options.NotifyClientCertificatePasswordFile).Trim();
            handler.ClientCertificates.Add(
                X509CertificateLoader.LoadPkcs12FromFile(options.NotifyClientCertificateFile, password));
        }

        if (!string.IsNullOrWhiteSpace(options.NotifyServerCaFile))
        {
            var ca = X509CertificateLoader.LoadCertificateFromFile(options.NotifyServerCaFile);
            handler.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
            {
                if (certificate is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                {
                    return false;
                }

                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(ca);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(certificate);
            };
        }

        return handler;
    }
}
