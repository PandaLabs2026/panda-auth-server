using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using Xunit;

namespace PandaAuth.Tests;

public class AuthorizationMfaClaimsTests
{
    [Fact]
    public async Task CreatePrincipal_CopiesMfaFactsOnlyFromTrustedSource()
    {
        using var provider = TestUserStoreHost.Create();
        var users = provider.GetRequiredService<PandaAuth.Server.Infrastructure.Security.UserService>();
        var user = new PandaUser { Audience = AccountAudience.Platform, UserName = "admin" };
        await users.CreateAsync(user, "Strong!Pass123");
        var controller = TestUserStoreHost.CreateAuthorizationController(provider);
        var source = await TestUserStoreHost.AuthenticatedPrincipalAsync(provider, user, MfaClaimTypes.Totp);

        var principal = await controller.CreatePrincipalAsync(user, [OpenIddictConstants.Scopes.OpenId], source);

        Assert.Equal(MfaClaimTypes.Totp, principal.FindFirst(MfaClaimTypes.Method)!.Value);
        Assert.NotNull(principal.FindFirst(MfaClaimTypes.VerifiedAt));
    }
}
