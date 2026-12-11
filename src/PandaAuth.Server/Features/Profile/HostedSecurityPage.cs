using Microsoft.Extensions.FileProviders;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

internal static class HostedSecurityPage
{
    public static void Map(WebApplication app)
    {
        var bundle = app.Configuration["Profile:HostedSecurityBundle"];
        if (string.IsNullOrWhiteSpace(bundle)) return;

        var directory = Path.GetFullPath(bundle, app.Environment.ContentRootPath);
        var entry = Path.Combine(directory, "hosted-security.html");
        var assets = Path.Combine(directory, "assets");
        if (!File.Exists(entry) || !Directory.Exists(assets))
            throw new InvalidOperationException("The PandaAuth hosted security bundle is incomplete.");

        var provider = new PhysicalFileProvider(assets);
        app.Lifetime.ApplicationStopped.Register(provider.Dispose);
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = provider,
            RequestPath = PandaAuthProfileApi.HostedSecurityPage + "/assets",
        });

        app.MapMethods(PandaAuthProfileApi.HostedSecurityPage, [HttpMethods.Get, HttpMethods.Head],
            (HttpContext context) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                context.Response.Headers["Referrer-Policy"] = "no-referrer";
                return Results.File(entry, "text/html; charset=utf-8");
            }).AllowAnonymous();
    }
}
