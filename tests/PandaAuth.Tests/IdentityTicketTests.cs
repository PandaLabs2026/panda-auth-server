extern alias IdentityWorkspace;

using System.Security.Claims;
using IdentityWorkspace::PandaAuth.IdentityWorkspace;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace PandaAuth.Tests;

public class IdentityTicketTests
{
    [Fact]
    public void OnlyTheSameActorCanRestartAfterShellLogin()
    {
        var original = new string('A', 64);
        var current = new ShellBinding("issuer", "actor", new string('B', 64));
        var properties = new AuthenticationProperties();
        properties.Items[AccountShell.SubjectProperty] = "actor";
        var identity = new ClaimsIdentity([new Claim("sub", "actor")], "workspace");
        var principal = new ClaimsPrincipal(identity);
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current));
        properties.Items[AccountShell.SessionProperty] = original;
        Assert.True(AccountShell.SameActorNewLogin(properties, principal, current));
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current with { Session = original }));
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current with { Subject = "other" }));
        properties.Items[AccountShell.SubjectProperty] = "other";
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current));
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current with { Subject = "other" }));
        properties.Items[AccountShell.SubjectProperty] = "actor";
        identity.AddClaim(new Claim("sub", "other"));
        Assert.False(AccountShell.SameActorNewLogin(properties, principal, current));
    }

    [Fact]
    public async Task ChallengeRetiresOnlyTheMismatchedWorkspaceHandle()
    {
        const string scheme = "workspace";
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var tickets = new IdentityTickets(cache);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        services.AddAuthentication(scheme).AddCookie(scheme, options =>
        {
            options.SessionStore = tickets;
            options.SlidingExpiration = false;
        });
        using var provider = services.BuildServiceProvider();
        async Task<string> Login(string session)
        {
            using var scope = provider.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            var properties = new AuthenticationProperties();
            properties.Items[AccountShell.SessionProperty] = session;
            properties.Items[AccountShell.SubjectProperty] = "actor";
            var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "actor")], scheme));
            await context.SignInAsync(scheme, principal, properties);
            return context.Response.Headers.SetCookie.ToString().Split(';')[0];
        }

        var old = await Login("old");
        var device = await Login("device");
        using var challenge = provider.CreateScope();
        var request = new DefaultHttpContext { RequestServices = challenge.ServiceProvider };
        request.Request.Headers.Cookie = old;
        await AccountShell.DiscardMismatchedTicketAsync(request, scheme, new("issuer", "actor", "old"));
        Assert.False(request.Response.Headers.ContainsKey("Set-Cookie"));
        await AccountShell.DiscardMismatchedTicketAsync(request, scheme, new("issuer", "actor", "new"));
        Assert.Contains("expires=", request.Response.Headers.SetCookie.ToString());

        async Task<string?> Read(string cookie)
        {
            using var scope = provider.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers.Cookie = cookie;
            return (await context.AuthenticateAsync(scheme)).Properties?.GetString(AccountShell.SessionProperty);
        }

        var fresh = await Login("new");
        Assert.Null(await Read(old));
        Assert.Equal("new", await Read(fresh));
        Assert.Equal("device", await Read(device));
    }
}
