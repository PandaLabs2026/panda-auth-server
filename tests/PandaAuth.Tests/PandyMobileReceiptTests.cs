using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PandyMobileReceiptTests
{
    [PostgresFact]
    public async Task FreshMobileLoginReturnsSignedNonceAndAuthenticationTime()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        Assert.True(await PandyMobileRegistrationCommand.CreateOrMatchAsync(apps));
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, FirstPartyClients.PandyMobile, "openid",
            callbackUri: new Uri("cn.pandalabs.pandy://callback"), publicClient: true, requireFreshLogin: true);
        var keys = new JsonWebKeySet(await browser.GetStringAsync("/.well-known/jwks"));
        var result = await new JsonWebTokenHandler { MapInboundClaims = false }.ValidateTokenAsync(
            tokens.GetProperty("id_token").GetString(), new TokenValidationParameters
            {
                ValidIssuer = "http://localhost/", ValidAudience = FirstPartyClients.PandyMobile,
                IssuerSigningKeys = keys.GetSigningKeys(), ValidateIssuerSigningKey = true,
                ValidateIssuer = true, ValidateAudience = true, ValidateLifetime = true,
                RequireExpirationTime = true, RequireSignedTokens = true
            });
        Assert.True(result.IsValid);
        var token = Assert.IsType<JsonWebToken>(result.SecurityToken);
        Assert.Equal("security-nonce", token.GetPayloadValue<string>("nonce"));
        Assert.Equal(fixture.UserId, token.Subject);
        Assert.True(token.GetPayloadValue<long>("auth_time") > 0);
    }
}
