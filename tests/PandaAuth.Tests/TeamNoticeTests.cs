using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class TeamNoticeTests : IDisposable
{
    private const string Issuer = "https://auth.pandacloud.cc/";
    private const string Address = "member@example.invalid";
    private const string Subject = "verified-person";
    private readonly Guid delivery = Guid.NewGuid();
    private readonly Guid lease = Guid.NewGuid();
    private readonly string queueToken = Path.GetTempFileName();
    private readonly string mailToken = Path.GetTempFileName();
    private readonly ServiceProvider services = TestUserStoreHost.Create();
    private readonly List<JsonElement> messages = [];
    private readonly List<JsonElement> receipts = [];
    private HttpStatusCode ack = HttpStatusCode.NoContent;
    private string deliveryStatus = "pending";
    private HttpStatusCode gateway = HttpStatusCode.Accepted;

    public TeamNoticeTests()
    {
        File.WriteAllText(queueToken, Guid.NewGuid().ToString("N"));
        File.WriteAllText(mailToken, Guid.NewGuid().ToString("N"));
    }

    public void Dispose()
    {
        services.Dispose();
        File.Delete(queueToken);
        File.Delete(mailToken);
    }

    private PandaAuthDbContext Db => services.GetRequiredService<PandaAuthDbContext>();

    private void User(bool confirmed = true, bool pending = false, bool platform = false, bool enabled = true)
    {
        Db.Users.Add(new PandaUser
        {
            Id = Subject, Email = Address, NormalizedEmail = Address.ToUpperInvariant(),
            EmailConfirmed = confirmed, EmailActivationPending = pending,
            Audience = platform ? AccountAudience.Platform : AccountAudience.Public,
            Status = enabled ? UserStatus.Active : UserStatus.Frozen,
        });
        Db.PublicAccountPreferences.Add(new() { UserId = Subject, Language = "en" });
        Db.SaveChanges();
    }

    private object Entry(string kind = "invitation", string? email = Address, string? subject = null,
        int minutes = 5, string issuer = Issuer, Guid? worker = null) => new
    {
        issuer, deliveryId = delivery, lease = worker ?? lease, kind, subject, email,
        expires = kind == "ownershipChanged" ? (DateTimeOffset?)null : DateTimeOffset.UtcNow.AddMinutes(minutes),
    };

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> reply) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(reply(request));
    }

    private static JsonElement Body(HttpRequestMessage request) =>
        JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());

    private async Task<bool> Consume(object? entry)
    {
        using var account = new HttpClient(new Handler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            if (request.RequestUri!.AbsolutePath == "/internal/team-notices/next")
                return entry is null ? new(HttpStatusCode.NoContent) :
                    new(HttpStatusCode.OK) { Content = JsonContent.Create(entry) };
            Assert.Equal("/internal/team-notices/ack", request.RequestUri.AbsolutePath);
            Assert.InRange(request.Content!.Headers.ContentLength!.Value, 1, 512);
            receipts.Add(Body(request));
            return new(ack);
        })) { BaseAddress = new("https://127.0.0.1:44001/") };
        using var notify = new HttpClient(new Handler(request =>
        {
            Assert.Equal("https://127.0.0.1:44002/v1/messages", request.RequestUri!.ToString());
            Assert.Equal(new AuthenticationHeaderValue("Bearer", File.ReadAllText(mailToken)), request.Headers.Authorization);
            Assert.Equal("panda-auth-server", request.Headers.GetValues("X-Notify-Producer").Single());
            messages.Add(Body(request));
            return new(gateway)
            {
                Content = JsonContent.Create(new { messageId = Guid.NewGuid(), status = deliveryStatus, replayed = false })
            };
        }));
        var sender = new NotifyEmailSender(notify, Options.Create(new EmailOptions
        {
            NotifyUrl = "https://127.0.0.1:44002", NotifyTenantId = "account-test", NotifyTokenFile = mailToken
        }), NullLogger<NotifyEmailSender>.Instance);
        return await new TeamNoticeConsumer(account, sender, Db, TimeProvider.System).ProcessAsync(default);
    }

    [Theory]
    [InlineData(false, "zh-CN")]
    [InlineData(true, "en")]
    public async Task Invites_by_exact_address_even_before_registration(bool registered, string language)
    {
        if (registered) User();
        Assert.True(await Consume(Entry()));
        var message = Assert.Single(messages);
        Assert.Equal("panda-auth", message.GetProperty("product").GetString());
        Assert.Equal(Address, message.GetProperty("to").GetString());
        Assert.Equal(language, message.GetProperty("locale").GetString());
        Assert.Equal("team-invitation", message.GetProperty("templateKey").GetString());
        Assert.Empty(message.GetProperty("variables").EnumerateObject());
        Assert.DoesNotContain(Subject, message.ToString());
        Assert.DoesNotContain(lease.ToString(), message.ToString());
        var receipt = Assert.Single(receipts);
        Assert.Equal(2, receipt.EnumerateObject().Count());
        Assert.Equal(delivery, receipt.GetProperty("deliveryId").GetGuid());
        Assert.Equal(lease, receipt.GetProperty("lease").GetGuid());
    }

    [Theory]
    [InlineData("transferRequested", "team-transfer-requested")]
    [InlineData("ownershipChanged", "team-ownership-changed")]
    public async Task Uses_verified_current_email_for_subject_only(string kind, string template)
    {
        User();
        var member = Db.Users.Single();
        member.Email = "current@example.test";
        member.NormalizedEmail = member.Email.ToUpperInvariant();
        await Db.SaveChangesAsync();
        Assert.True(await Consume(Entry(kind, null, Subject)));
        var message = Assert.Single(messages);
        Assert.Equal(member.Email, message.GetProperty("to").GetString());
        Assert.Equal("en", message.GetProperty("locale").GetString());
        Assert.Equal(template, message.GetProperty("templateKey").GetString());
        Assert.Empty(message.GetProperty("variables").EnumerateObject());
        Assert.DoesNotContain(Subject, message.ToString());
    }

    [Theory]
    [InlineData(false, false, false, true)]
    [InlineData(true, true, false, true)]
    [InlineData(true, false, true, true)]
    [InlineData(true, false, false, false)]
    public async Task Never_uses_an_ineligible_contact(bool confirmed, bool pending, bool platform, bool enabled)
    {
        User(confirmed, pending, platform, enabled);
        Assert.True(await Consume(Entry("ownershipChanged", null, Subject)));
        Assert.True(await Consume(Entry("transferRequested", null, "missing")));
        Assert.Empty(messages);
        Assert.Equal(2, receipts.Count);
    }

    [Fact]
    public async Task Rejects_expired_foreign_or_misdirected_payloads()
    {
        User();
        Assert.False(await Consume(null));
        foreach (var entry in new[]
        {
            Entry(issuer: "https://other.invalid/"), Entry(worker: Guid.Empty),
            Entry(email: "name <member@example.invalid>"), Entry(email: "outside@example.com"),
            Entry(subject: Subject), Entry("transferRequested", Address, Subject),
            Entry("transferRequested", null, null), Entry("unsupported"),
            Entry("ownershipChanged", null, "x/y"),
        })
            await Assert.ThrowsAsync<InvalidDataException>(() => Consume(entry));
        Assert.True(await Consume(Entry(minutes: -1)));
        Assert.True(await Consume(Entry("transferRequested", null, Subject, minutes: -1)));
        Assert.Empty(messages);
        Assert.Equal(2, receipts.Count);
    }

    [Theory]
    [InlineData("failed")]
    [InlineData("cancelled")]
    [InlineData("rejected")]
    [InlineData("invalid")]
    public async Task A_202_without_an_accepted_operation_cannot_acknowledge(string status)
    {
        deliveryStatus = status;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Consume(Entry()));
        Assert.Empty(receipts);
    }

    [Fact]
    public async Task Gateway_failure_or_lost_receipt_does_not_mint_a_new_delivery()
    {
        gateway = HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Consume(Entry()));
        gateway = HttpStatusCode.OK;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Consume(Entry(worker: Guid.NewGuid())));
        Assert.Empty(receipts);
        gateway = HttpStatusCode.Accepted;
        ack = HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<HttpRequestException>(() => Consume(Entry(worker: Guid.NewGuid())));
        ack = HttpStatusCode.NoContent;
        Assert.True(await Consume(Entry(worker: Guid.NewGuid())));
        Assert.Equal(4, messages.Count);
        Assert.All(messages, message => Assert.Equal($"auth-team:{delivery:N}", message.GetProperty("idempotencyKey").GetString()));
        Assert.Equal(2, receipts.Count);
        Assert.NotEqual(receipts[0].GetProperty("lease").GetGuid(), receipts[1].GetProperty("lease").GetGuid());
    }

    [Fact]
    public void Isolated_and_disabled_by_default()
    {
        var registrations = new ServiceCollection();
        TeamNoticeDelivery.Register(registrations, new ConfigurationBuilder().Build(), false, Issuer);
        Assert.Empty(registrations);
        var settings = new Dictionary<string, string?>
        {
            ["TeamNotices:Url"] = "https://127.0.0.1:44001",
            ["TeamNotices:TokenFile"] = queueToken,
            ["Email:NotifyUrl"] = "https://127.0.0.1:44002",
            ["Email:NotifyTokenFile"] = mailToken,
            ["Email:NotifyTenantId"] = "account-test",
        };
        void Configure(bool dev = true, string issuer = Issuer) => TeamNoticeDelivery.Register(registrations,
            new ConfigurationBuilder().AddInMemoryCollection(settings).Build(), dev, issuer);
        Assert.Throws<InvalidOperationException>(() => Configure(false));
        Assert.Throws<InvalidOperationException>(() => Configure(true, "https://other.invalid/"));
        foreach (var foreign in new[] { "http://127.0.0.1:1234", "https://remote.test", "https://u@127.0.0.1",
                                       "https://127.0.0.1:44001/path", "https://127.0.0.1:44001", "https://127.0.0.1:44003?query" })
        {
            settings["Email:NotifyUrl"] = foreign;
            Assert.Throws<InvalidOperationException>(() => Configure());
        }
        settings["Email:NotifyUrl"] = "https://127.0.0.1:44002";
        settings["TeamNotices:TokenFile"] = mailToken;
        Assert.Throws<InvalidOperationException>(() => Configure());
        settings["TeamNotices:TokenFile"] = queueToken;
        Configure();
        Assert.Contains(registrations, item => item.ImplementationType == typeof(TeamNoticeDelivery));
    }
}
