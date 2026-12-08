using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class PublicRegistrationProtocolTests
{
    [PostgresFact]
    public async Task Disabled_public_registration_is_not_available()
    {
        await using var fixture = await SecurityProtocolFixture.CreateAsync();
        using var browser = fixture.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/register")).StatusCode);
    }

    [PostgresFact]
    public async Task Two_public_accounts_confirm_email_and_sign_in_independently()
    {
        var mailbox = new Mailbox();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:PublicRegistrationPilot"] = "true",
                ["Auth:PublicRegistrationPilotClientId"] = "knowledge-personal-pilot" });
        using var first = fixture.Browser();
        using var second = fixture.Browser();
        const string register = "/account/register";
        const string confirm = "/account/register/confirm";
        const string login = "/account/login";
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        const string alice = "alice@example.test";
        const string bob = "bob@example.test";

        Assert.Equal(HttpStatusCode.OK, (await Form(first, register, ("Email", alice))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Form(second, register, ("Email", bob))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await Form(second, confirm, ("Email", bob), ("Token", mailbox.Tokens[alice]), ("Password", password))).StatusCode);
        foreach (var (browser, email) in new[] { (first, alice), (second, bob) })
        {
            var result = await Form(browser, confirm, ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password));
            Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest,
                (await Form(browser, confirm, ("Email", email), ("Token", mailbox.Tokens[email]), ("Password", password))).StatusCode);
            Assert.Equal(HttpStatusCode.Redirect,
                (await Form(browser, login, ("UserName", email), ("Password", password), ("ReturnUrl", "/me/"))).StatusCode);
        }
        await using var db = fixture.Context();
        var accounts = db.Users.Where(u => u.Email == alice || u.Email == bob).ToArray();
        Assert.Equal(2, accounts.Length);
        Assert.All(accounts, u => Assert.True(u.EmailConfirmed));
        Assert.NotEqual(accounts[0].Id, accounts[1].Id);
    }

    [PostgresFact]
    public async Task Public_registration_cannot_attach_a_password_to_a_historical_email_account()
    {
        var mailbox = new Mailbox();
        await using var fixture = await SecurityProtocolFixture.CreateAsync(
            services => services.RemoveAll<IEmailSender>().AddSingleton<IEmailSender>(mailbox),
            new Dictionary<string, string> { ["Auth:PublicRegistrationPilot"] = "true",
                ["Auth:PublicRegistrationPilotClientId"] = "knowledge-personal-pilot" });
        using var scope = fixture.Host.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var verification = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        const string email = "unconfirmed-historical@example.test";
        var historical = new PandaUser { UserName = email, Email = email, RegisterChannel = RegisterChannel.Email };
        Assert.True((await users.CreateAsync(historical)).Succeeded);
        using var browser = fixture.Browser();
        using var started = await Form(browser, "/account/register", ("Email", email));
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.False(mailbox.Tokens.ContainsKey(email));

        Assert.True((await verification.BeginEmailConfirmationAsync(historical.Id)).Succeeded);
        var token = mailbox.Tokens[email];
        var password = "Aa9!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var confirmation = await Form(browser, "/account/register/confirm",
            ("Email", email), ("Token", token), ("Password", password));
        Assert.Equal(HttpStatusCode.BadRequest, confirmation.StatusCode);
        Assert.True((await verification.ConsumeEmailConfirmationAsync(historical.Id, token)).Succeeded);
        await using var db = fixture.Context();
        var persisted = db.Users.Single(user => user.Id == historical.Id);
        Assert.True(persisted.EmailConfirmed);
        Assert.False(persisted.IsPublicSelfRegistered);
        Assert.Null(persisted.PasswordHash);
    }

    private static async Task<HttpResponseMessage> Form(HttpClient browser, string path, params (string Key, string Value)[] fields)
    {
        using var page = await browser.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var hidden = Regex.Match(await page.Content.ReadAsStringAsync(),
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(hidden.Success);
        using var form = new FormUrlEncodedContent(fields.Append(("__RequestVerificationToken", hidden.Groups[1].Value))
            .Select(field => new KeyValuePair<string, string>(field.Item1, field.Item2)));
        return await browser.PostAsync(path, form);
    }

    private sealed class Mailbox : IEmailSender
    {
        internal ConcurrentDictionary<string, string> Tokens { get; } = new();
        public Task SendEmailConfirmationAsync(string email, string token, CancellationToken ct)
        {
            Tokens[email] = token;
            return Task.CompletedTask;
        }
        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct) => throw new NotSupportedException();
        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => throw new NotSupportedException();
    }
}
