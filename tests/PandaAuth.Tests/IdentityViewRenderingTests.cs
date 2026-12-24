using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Features.Account;
using Microsoft.AspNetCore.TestHost;
using PandaAuth.Server.IdentityViewTests;
using Xunit;
namespace PandaAuth.Tests;

public sealed class IdentityViewRenderingTests
{
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, true, true)]
    public void DirectAccountLoginWaitsForBothClientCutovers(bool web, bool admin, bool required)
    {
        var request = new Microsoft.AspNetCore.Http.DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new("account.pandacloud.cc");
        var config = new ConfigurationManager();
        config["Auth:EmailLogin:AccountWebEnabled"] = web.ToString();
        config["Auth:EmailLogin:AccountAdminEnabled"] = admin.ToString();
        Assert.Equal(required, BrowserLogin.RequiresAccountEmail(request, config));
        request.Host = new("auth.pandacloud.cc");
        Assert.False(BrowserLogin.RequiresAccountEmail(request, config));
    }

    [Fact]
    public async Task EmailRecoveryLinksKeepTheOriginalLoginTransaction()
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://account.pandacloud.cc/fixture/");
        client.DefaultRequestHeaders.Add("X-Panda-Recovery-Page", "enabled");
        var login = await client.GetStringAsync("email-login");
        const string target = "/login?continuation=email.test_1";
        var query = "?returnUrl=" + Uri.EscapeDataString(target);
        Assert.Contains("/account/forgot-password" + query, login);
        Assert.Contains("/account/activate" + query, login);
        Assert.Contains("href=\"" + target + "\"", await client.GetStringAsync("email-forgot"));
        var reset = await client.GetStringAsync("email-reset");
        Assert.Contains("href=\"" + target + "\"", reset);
        Assert.Contains("/account/forgot-password" + query, reset);
        app.Services.GetRequiredService<IConfiguration>()["Auth:UnifiedAccountAdmission:Enabled"] = "true";
        Assert.Contains("href=\"/forgot-password" + query, await client.GetStringAsync("email-login"));
        Assert.Contains("href=\"/forgot-password" + query, await client.GetStringAsync("email-reset"));
        client.DefaultRequestHeaders.Remove("X-Panda-Recovery-Page");
        Assert.Contains("/account/forgot-password" + query, await client.GetStringAsync("email-login"));
    }

    [Theory]
    [InlineData("//other.invalid/login?continuation=email.test")]
    [InlineData("/login?continuation=email.test&flow=public")]
    [InlineData("/login?continuation=email.")]
    [InlineData("/login?continuation=email.test%23fragment")]
    [InlineData("/account/login?continuation=email.test")]
    public void RecoveryNeverDirectlyRedirectsToArbitraryInput(string target)
    {
        var request = new Microsoft.AspNetCore.Http.DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new("account.pandacloud.cc");
        Assert.False(BrowserLogin.IsRecoveryLogin(request, target));
    }

    [Theory]
    [InlineData(false, false, "/login")]
    [InlineData(false, true, "/login?flow=email")]
    [InlineData(true, false, "/login?flow=public")]
    [InlineData(true, true, "/login?flow=public-email")]
    public void AccountLoginUrl_PreservesExistingHandlersAndEncodesReturn(bool isPublic, bool email, string expected)
    {
        var request = new Microsoft.AspNetCore.Http.DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new("account.pandacloud.cc");
        Assert.Equal(expected, BrowserLogin.PathFor(request, isPublic, email));
        Assert.Equal(expected + (expected.Contains('?') ? "&" : "?") + "returnUrl=%2Fme%3Fa%3D1%26b%3D2",
            BrowserLogin.PathFor(request, isPublic, email, "/me?a=1&b=2"));
        request.Host = new("auth.pandacloud.cc");
        Assert.Equal((isPublic ? "/account/public/login" : "/account/login") + (email ? "/email" : ""),
            BrowserLogin.PathFor(request, isPublic, email));
    }

    [Theory]
    [InlineData("login")]
    [InlineData("login-error")]
    [InlineData("challenge")]
    [InlineData("forgot")]
    public async Task AccountBrowserViews_KeepFormsAndUseAccountIdentity(string page)
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var html = await client.GetStringAsync("https://account.pandacloud.cc/fixture/" + page);
        Assert.Contains("<title>Panda Account | Panda Labs</title>", html);
        Assert.Contains("/me/pandaaccount-logo-horizontal.png", html);
        Assert.DoesNotContain("PandaAuth", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("__RequestVerificationToken", html);
        Assert.DoesNotContain("/account/login", html);
        if (page.StartsWith("login", StringComparison.Ordinal)) Assert.Contains("action=\"/login\"", html);
        else Assert.Contains("href=\"/login", html);
    }

    [Theory]
    [InlineData("login")]
    [InlineData("challenge")]
    [InlineData("recovery")]
    [InlineData("blocked")]
    [InlineData("mfa-enroll")]
    [InlineData("mfa-assert")]
    [InlineData("forgot")]
    [InlineData("reset")]
    [InlineData("change-password")]
    [InlineData("confirm-email")]
    [InlineData("change-email")]
    [InlineData("confirm-email-change")]
    public async Task ActualIdentityViews_RenderOneLightResponsiveHeading_WithoutChangingForms(string page)
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var response = await client.GetAsync("/fixture/" + page);
        response.EnsureSuccessStatusCode();
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("aria-labelledby=\"identity-title\"", html);
        Assert.Equal(1, html.Split("<h1").Length - 1);
        Assert.Contains("/account/brand/pandaauth-logo-horizontal.png", html);
        Assert.Contains("100svh", html);
        Assert.DoesNotContain("Phase 0", html);
        if (page is not "blocked") Assert.Contains("__RequestVerificationToken", html);
        if (page is not "blocked" and not "confirm-email") Assert.Contains("/me/security?tab=totp", html);
    }

    [Fact]
    public async Task InvalidLogin_AnnouncesAndFocusesTheError_WithoutLeakingDraftPassword()
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var html = await client.GetStringAsync("/fixture/login-error");
        Assert.Contains("role=\"alert\"", html);
        Assert.Contains("tabindex=\"-1\" autofocus=\"autofocus\"", html);
        Assert.Contains("validation-summary-errors", html);
        Assert.Contains("autocomplete=\"current-password\"", html);
        Assert.DoesNotContain("autofocus", html.Split("<input").Single(part => part.Contains("name=\"UserName\"")).Split('>')[0]);
    }

    [Theory]
    [InlineData("login-error", false, false)]
    [InlineData("login-password-error", false, true)]
    [InlineData("login-user-error", true, false)]
    public async Task LoginOnlyMarksFieldsWithTheirOwnValidationErrors(string page, bool accountInvalid, bool passwordInvalid)
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var html = await client.GetStringAsync("/fixture/" + page);
        var account = html.Split("<input").Single(part => part.Contains("name=\"UserName\"")).Split('>')[0];
        var password = html.Split("<input").Single(part => part.Contains("name=\"Password\"")).Split('>')[0];
        Assert.Equal(accountInvalid, account.Contains("aria-invalid=\"true\""));
        Assert.Equal(accountInvalid, account.Contains("aria-describedby=\"login-error\""));
        Assert.Equal(passwordInvalid, password.Contains("aria-invalid=\"true\""));
        Assert.Equal(passwordInvalid, password.Contains("aria-describedby=\"login-error\""));
        Assert.Contains("id=\"login-error\"", html);
    }

    [Fact]
    public async Task ContinuationLogin_ExplainsTheReturnWithoutChangingFormFields()
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var continued = await client.GetStringAsync("/fixture/email-login");
        Assert.Contains("class=\"login-context\"", continued);
        Assert.Contains("name=\"Continuation\"", continued);
        Assert.Contains("name=\"ReturnUrl\"", continued);
        Assert.Contains("__RequestVerificationToken", continued);
        Assert.DoesNotContain("class=\"login-context\"", await client.GetStringAsync("/fixture/login"));
    }

    [Fact]
    public async Task Preview_CannotExecuteProductionActions_ButPreservesActualFormTargets()
    {
        await using var app = IdentityPreview.Build(RepositoryRoot(), host => host.UseTestServer());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var html = await client.GetStringAsync("/fixture/login");
        Assert.Contains("action=\"/account/login\"", html);
        Assert.Equal(System.Net.HttpStatusCode.NotFound, (await client.PostAsync("/account/login", new StringContent(""))).StatusCode);
        Assert.Equal(System.Net.HttpStatusCode.NotFound, (await client.GetAsync("/connect/authorize")).StatusCode);
        Assert.Equal(System.Net.HttpStatusCode.OK, (await client.GetAsync("/account/mfa.js")).StatusCode);
    }

    private static string RepositoryRoot()
    {
        return TestPaths.Repository();
    }
}
