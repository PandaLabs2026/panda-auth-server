using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PandaAuth.Server.Features.SessionState;
using PandaAuth.Shared;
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
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = "email", Resources = { FirstPartyClients.PandyServer }
        });
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.PandyServer, ClientSecret = SecurityProtocolFixture.Secret,
            ClientType = OpenIddictConstants.ClientTypes.Confidential,
            Permissions = { OpenIddictConstants.Permissions.Endpoints.Introspection }
        });
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var browser = fixture.Browser();
        var tokens = await fixture.IssueAsync(browser, FirstPartyClients.PandyMobile, "openid email",
            callbackUri: new Uri("cn.pandalabs.pandy://callback"), publicClient: true, requireFreshLogin: true, nonce: nonce);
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
        Assert.Equal(nonce, token.GetPayloadValue<string>("nonce"));
        Assert.Equal(fixture.UserId, token.Subject);
        var authTime = token.GetPayloadValue<long>("auth_time");
        Assert.True(authTime > 0);
        Assert.Equal("RS256", token.Alg);
        var access = tokens.GetProperty("access_token").GetString()!;
        Assert.True(token.GetPayloadValue<string>("at_hash") ==
            Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(access))[..16]));

        async Task<JsonElement> Inspect()
        {
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = FirstPartyClients.PandyServer,
                ["client_secret"] = SecurityProtocolFixture.Secret, ["token"] = access
            });
            using var response = await browser.PostAsync("/connect/introspect", form);
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            return json.RootElement.Clone();
        }

        var active = await Inspect();
        Assert.True(active.GetProperty("active").GetBoolean());
        Assert.Equal(fixture.UserId, active.GetProperty("sub").GetString());
        Assert.Equal(FirstPartyClients.PandyMobile, active.GetProperty("client_id").GetString());
        Assert.Equal(authTime, active.GetProperty("auth_time").GetInt64());
        var audience = active.GetProperty("aud");
        Assert.True(audience.ValueKind == JsonValueKind.Array
            ? audience.EnumerateArray().Any(a => a.GetString() == FirstPartyClients.PandyServer)
            : audience.GetString() == FirstPartyClients.PandyServer);
        var sessions = scope.ServiceProvider.GetRequiredService<SessionRevocationService>();
        await sessions.RevokeAsync(PandaAuthSessionApi.SsoPartition,
            token.GetPayloadValue<string>(PandaAuthClaims.SsoSessionId), default);
        Assert.False((await Inspect()).GetProperty("active").GetBoolean());
    }
}
