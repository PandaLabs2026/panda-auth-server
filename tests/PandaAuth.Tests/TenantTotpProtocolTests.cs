using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TenantTotpProtocolTests
{
    [PostgresFact]
    public async Task NativePasswordOnlyFollowsTenantPolicyAndRequiredEnrollmentDoesNotIssueAnEarlySession()
    {
        var settings = NativeLoginRouteTests.Settings();
        settings["Auth:TenantTotpDedicatedTenant"] = "t9876";
        settings["Auth:RateLimit:AccountPerMinute"] = "10";
        await using var fixture = await SecurityProtocolFixture.CreateAsync(settings: settings);
        await NativeLoginRouteTests.RegisterAsync(fixture, NativeLoginRouteTests.ClientId);
        const string password = "Isolated!PolicyPass12345";
        var member = new PandaUser { Audience = AccountAudience.Platform, UserName = "policy-member", EmailConfirmed = true };
        await using (var setup = fixture.Host.Services.CreateAsyncScope())
        {
            var users = setup.ServiceProvider.GetRequiredService<UserService>();
            Assert.True((await users.CreateAsync(member, password)).Succeeded);
            var policy = setup.ServiceProvider.GetRequiredService<TenantTotpPolicyService>();
            Assert.Equal(TenantTotpMode.Disabled, (await policy.ActivateAsync(default))?.Mode);
        }
        using var browser = fixture.Host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://" + NativeLoginRouteTests.Host),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });
        var verifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        using var native = await browser.PostAsync(NativeLoginRouteTests.Path, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["step"] = "password",
            ["client_id"] = NativeLoginRouteTests.ClientId,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["nonce"] = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),
            ["username"] = member.UserName!,
            ["password"] = password,
        }));
        Assert.Equal(HttpStatusCode.Conflict, native.StatusCode);
        Assert.Equal("browser_login_required", (await native.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.False(native.Headers.Contains("Set-Cookie"));

        using var accepted = await NativePasswordAsync(password);
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        Assert.False(accepted.Headers.Contains("Set-Cookie"));
        var acceptedCode = (await accepted.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("authorization_code").GetString()!;
        using var tokens = await RedeemAsync(acceptedCode);
        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
        var identity = (await tokens.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id_token").GetString()!;
        using var claims = JsonDocument.Parse(WebEncoders.Base64UrlDecode(identity.Split('.')[1]));
        Assert.DoesNotContain("totp", claims.RootElement.GetRawText(), StringComparison.OrdinalIgnoreCase);
        using var replay = await RedeemAsync(acceptedCode);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);

        using var incorrect = await NativePasswordAsync("AnIncorrectIsolatedPassword");
        Assert.Equal(HttpStatusCode.Unauthorized, incorrect.StatusCode);
        Assert.False((await incorrect.Content.ReadFromJsonAsync<JsonElement>()).TryGetProperty("authorization_code", out _));

        using var pendingPassword = await NativePasswordAsync(password);
        Assert.Equal(HttpStatusCode.OK, pendingPassword.StatusCode);
        var pendingCode = (await pendingPassword.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("authorization_code").GetString()!;

        await using (var change = fixture.Host.Services.CreateAsyncScope())
        {
            var policy = change.ServiceProvider.GetRequiredService<TenantTotpPolicyService>();
            Assert.Equal(TenantTotpMode.Required, (await policy.SetRequiredAsync(fixture.UserId, 1, required: true, default))?.Mode);
        }

        using var stale = await RedeemAsync(pendingCode);
        Assert.Equal(HttpStatusCode.BadRequest, stale.StatusCode);
        using var requiresEnrollment = await NativePasswordAsync(password);
        Assert.Equal(HttpStatusCode.Conflict, requiresEnrollment.StatusCode);
        Assert.Equal("browser_login_required", (await requiresEnrollment.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        using var loginPage = await browser.GetAsync("/account/login");
        using var login = await PostAsync("/account/login", await loginPage.Content.ReadAsStringAsync(),
            new() { ["UserName"] = member.UserName!, ["Password"] = password, ["ReturnUrl"] = "/me/" });
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.Equal("/account/mfa/enroll", login.Headers.Location?.OriginalString);
        Assert.DoesNotContain(login.Headers.GetValues("Set-Cookie"), value => value.StartsWith(LoginSessionService.Scheme + "="));
        using var pendingStatus = await browser.GetAsync("/account/mfa/user/status");
        Assert.NotEqual(HttpStatusCode.OK, pendingStatus.StatusCode);

        using var enrollmentPage = await browser.GetAsync("/account/mfa/enroll");
        Assert.Equal(HttpStatusCode.OK, enrollmentPage.StatusCode);
        using var startEnrollment = await PostAsync("/account/mfa/enroll/begin", await enrollmentPage.Content.ReadAsStringAsync(), []);
        Assert.Equal(HttpStatusCode.OK, startEnrollment.StatusCode);
        var form = await startEnrollment.Content.ReadAsStringAsync();
        Guid id;
        string code;
        await using (var proof = fixture.Host.Services.CreateAsyncScope())
        {
            var db = proof.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            var factor = await db.TotpFactors.SingleAsync(candidate => candidate.UserId == member.Id && candidate.RevokedAt == null);
            id = factor.Id;
            var secret = proof.ServiceProvider.GetRequiredService<TotpSecretProtector>().Unprotect(
                member.Id, id, new ProtectedTotpSecret(factor.KeyVersion, factor.Nonce, factor.Ciphertext, factor.Tag));
            code = TestGrants.TotpCode(secret);
        }
        using var confirmed = await PostAsync("/account/mfa/enroll/confirm", form,
            new() { ["factorId"] = id.ToString(), ["code"] = code });
        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);
        Assert.Equal("/me/", confirmed.Headers.Location?.OriginalString);
        using var activeStatus = await browser.GetAsync("/account/mfa/user/status");
        Assert.Equal(HttpStatusCode.OK, activeStatus.StatusCode);
        Assert.True((await activeStatus.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("hasActiveFactor").GetBoolean());

        Task<HttpResponseMessage> NativePasswordAsync(string candidate) =>
            browser.PostAsync(NativeLoginRouteTests.Path, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["step"] = "password",
                ["client_id"] = NativeLoginRouteTests.ClientId,
                ["code_challenge"] = challenge,
                ["code_challenge_method"] = "S256",
                ["nonce"] = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),
                ["username"] = member.UserName!,
                ["password"] = candidate,
                ["accept_password_only"] = "true",
            }));

        Task<HttpResponseMessage> RedeemAsync(string code) =>
            browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = NativeLoginRouteTests.ClientId,
                ["code"] = code,
                ["code_verifier"] = verifier,
                ["redirect_uri"] = new Uri(browser.BaseAddress!, "/connect/native/callback").AbsoluteUri,
            }));

        Task<HttpResponseMessage> PostAsync(string path, string html, Dictionary<string, string> fields)
        {
            var token = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
            Assert.True(token.Success, "Antiforgery token was not rendered.");
            fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(token.Groups[1].Value);
            return browser.PostAsync(path, new FormUrlEncodedContent(fields));
        }
    }
}
