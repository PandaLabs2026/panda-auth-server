using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using OpenIddict.Abstractions;
using OpenIddict.Client;
using OpenIddict.Client.AspNetCore;
using PandaAuth.DemoClient;

var builder = WebApplication.CreateBuilder(args);

var issuer = new Uri(builder.Configuration["Auth:Issuer"] ?? "http://localhost:9004/");
var sampleApplication = SampleApplication.Load(builder.Configuration, issuer);
if (sampleApplication is not null)
{
    builder.Services.AddSingleton(sampleApplication);
    var applicationName = "PandaAuth.DemoClient." + sampleApplication.Key;
    builder.Services.AddDataProtection().SetApplicationName(applicationName);
    builder.Services.AddAntiforgery(options =>
    {
        options.Cookie.Name = applicationName + ".Antiforgery";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    });
    builder.Services.AddHttpClient(SampleApplication.IntrospectionClient, client =>
    {
        client.BaseAddress = issuer;
        client.Timeout = TimeSpan.FromSeconds(4);
    }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
    });
}

builder.Services.AddControllersWithViews();

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIddictClientAspNetCoreDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.Cookie.Name = sampleApplication is null ? "PandaAuth.DemoClient" : "PandaAuth.DemoClient." + sampleApplication.Key;
        if (sampleApplication is not null) options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
    });

builder.Services.AddOpenIddict()
    .AddClient(options =>
    {
        options.AllowAuthorizationCodeFlow();
        options.AllowRefreshTokenFlow();
        // The demo keeps tokens in its protected authentication ticket, not an
        // OpenIddict database. Ephemeral state keys are suitable for this local,
        // single-process sample; restarting invalidates pending login state.
        options.DisableTokenStorage();
        options.AddEphemeralEncryptionKey();
        options.AddEphemeralSigningKey();
        options.UseSystemNetHttp();
        var aspNetCore = options.UseAspNetCore()
            .EnableRedirectionEndpointPassthrough()
            .EnablePostLogoutRedirectionEndpointPassthrough()
            .EnableErrorPassthrough();
        // The documented sample callback is HTTP loopback. Never relax the
        // HTTPS requirement outside the local Development environment.
        if (builder.Environment.IsDevelopment())
            aspNetCore.DisableTransportSecurityRequirement();

        var registration = new OpenIddictClientRegistration
        {
            ProviderName = "pandaauth",
            Issuer = issuer,
            ClientId = sampleApplication?.WebClientId ?? "demo-public",
            ClientSecret = sampleApplication?.WebClientSecret,
            Scopes =
            {
                OpenIddictConstants.Scopes.OpenId,
                OpenIddictConstants.Scopes.Profile,
                OpenIddictConstants.Scopes.Email,
                OpenIddictConstants.Scopes.Roles,
                OpenIddictConstants.Scopes.OfflineAccess,
            },
            RedirectUri = new Uri(sampleApplication?.Origin ?? new Uri("http://localhost:5201/"), "callback/login/pandaauth"),
            PostLogoutRedirectUri = sampleApplication?.Origin ?? new Uri("http://localhost:5201/"),
        };
        if (sampleApplication is not null) registration.Scopes.Add(sampleApplication.Scope);
        options.AddRegistration(registration);
    });

var app = builder.Build();

app.MapControllers();

app.Run();

public partial class Program;
