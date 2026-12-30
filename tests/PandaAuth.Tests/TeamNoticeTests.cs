using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Account;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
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

    private async Task<bool> Consume(object? entry, TeamNoticeRecipients? recipients = null)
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
        return await new TeamNoticeConsumer(account, sender, Db, TimeProvider.System, recipients).ProcessAsync(default);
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
        TeamNoticeDelivery.Configure(registrations, new ConfigurationBuilder().Build(), "Production", Issuer);
        Assert.Empty(registrations);
        var settings = new Dictionary<string, string?>
        {
            ["TeamNotices:Url"] = "https://127.0.0.1:44001",
            ["TeamNotices:TokenFile"] = queueToken,
            ["Email:NotifyUrl"] = "https://127.0.0.1:44002",
            ["Email:NotifyTokenFile"] = mailToken,
            ["Email:NotifyTenantId"] = "account-test",
        };
        void Configure(bool dev = true, string issuer = Issuer) => TeamNoticeDelivery.Configure(registrations,
            new ConfigurationBuilder().AddInMemoryCollection(settings).Build(), dev ? "Development" : "Production", issuer);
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

    private TeamNoticeRecipients Approve(params string[] rows)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, rows);
            return TeamNoticeRecipients.Load(path);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Approval_is_specific_to_address_and_purpose_and_requires_the_current_verified_contact()
    {
        if (!OperatingSystem.IsLinux()) return;
        var invites = Approve($"invite\t{Address}");
        var security = Approve($"subject\t{Subject}\t{Address}");
        var transfer = Entry("transferRequested", null, Subject);
        await Assert.ThrowsAsync<InvalidDataException>(() => Consume(Entry(), security));
        await Assert.ThrowsAsync<InvalidDataException>(() => Consume(Entry(email: "other@example.invalid"), invites));
        await Assert.ThrowsAsync<InvalidDataException>(() => Consume(transfer, invites));
        await Assert.ThrowsAsync<InvalidDataException>(() => Consume(transfer, security));
        Assert.Empty(messages);
        Assert.Empty(receipts);

        Assert.True(await Consume(Entry(), invites));
        Assert.Equal("zh-CN", Assert.Single(messages).GetProperty("locale").GetString());
        User();
        Assert.True(await Consume(transfer, security));
        Assert.Equal("en", messages[1].GetProperty("locale").GetString());
        Db.Users.Single().Email = "changed@example.invalid";
        Db.SaveChanges();
        await Assert.ThrowsAsync<InvalidDataException>(() => Consume(Entry("ownershipChanged", null, Subject), security));
        Assert.Equal(2, messages.Count);
        Assert.Equal(2, receipts.Count);
    }

    [Fact]
    public void Invalid_or_ambiguous_rosters_are_rejected()
    {
        if (!OperatingSystem.IsLinux()) return;
        Assert.Throws<InvalidOperationException>(() => Approve());
        Assert.Throws<InvalidOperationException>(() => Approve("invite\t*@example.invalid"));
        Assert.Throws<InvalidOperationException>(() => Approve($"invite\t{Address}", $"invite\t{Address}"));
        Assert.Throws<InvalidOperationException>(() => Approve($"invite\tDisplay <{Address}>"));
        Assert.Throws<InvalidOperationException>(() => Approve($"subject\tbad/value\t{Address}"));
        Assert.Throws<InvalidOperationException>(() => Approve($"subject\t{Subject}\t{Address}",
            $"subject\t{Subject}\tsecond@example.invalid"));
    }

    [Fact]
    public void Production_pair_requires_explicit_approval_private_files_and_separate_transport_trust()
    {
        if (!OperatingSystem.IsLinux()) return;
        var root = Directory.CreateTempSubdirectory();
        try
        {
            string FileInRoot(string name, byte[] data)
            {
                var path = Path.Combine(root.FullName, name);
                File.WriteAllBytes(path, data);
                File.SetUnixFileMode(path, UnixFileMode.UserRead);
                return path;
            }
            using var ca = NotifyTransportHandlerTests.CreateCertificateAuthority();
            using var other = NotifyTransportHandlerTests.CreateCertificateAuthority();
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(
                "CN=panda-auth-server", key, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
            var queueCa = FileInRoot("queue.cer", ca.RawData);
            var settings = new Dictionary<string, string?>
            {
                ["TeamNotices:PublicPilot"] = "true",
                ["TeamNotices:Url"] = "https://127.0.0.1:44411",
                ["TeamNotices:ServerCaFile"] = queueCa,
                ["TeamNotices:TokenFile"] = queueToken,
                ["TeamNotices:RecipientsFile"] = FileInRoot("approved", System.Text.Encoding.UTF8.GetBytes($"invite\t{Address}")),
                ["Email:Transport"] = "Notify",
                ["Email:NotifyUrl"] = "https://127.0.0.1:44412",
                ["Email:NotifyServerCaFile"] = FileInRoot("mail.cer", other.RawData),
                ["Email:NotifyClientCertificateFile"] = FileInRoot("client.pfx",
                    cert.Export(X509ContentType.Pfx)),
                ["Email:NotifyTenantId"] = "fixture",
            };
            void Configure(string env = "Production", string? field = null, string? value = null)
            {
                var config = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
                if (field != null) config[field] = value;
                var registrations = new ServiceCollection();
                TeamNoticeDelivery.Configure(registrations, config, env, Issuer);
                Assert.Contains(registrations, item => item.ImplementationType == typeof(TeamNoticeDelivery));
            }
            Configure();
            // A private team roster never opts a verified address in to login notices.
            var config = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
            var email = config.GetSection(EmailOptions.SectionName).Get<EmailOptions>()!;
            NewEnvironmentRecipients? LoginRecipients() => NewEnvironmentDelivery.Validate(config, email, true, Issuer);
            Assert.Null(LoginRecipients());
            config[NewEnvironmentDelivery.Detection] = "true";
            Assert.Throws<InvalidOperationException>(LoginRecipients);
            config[NewEnvironmentDelivery.Enabled] = "true";
            Assert.Throws<InvalidOperationException>(LoginRecipients);
            const string roster = "Email:NewEnvironmentRecipientsFile";
            config[roster] = settings["TeamNotices:RecipientsFile"];
            Assert.Throws<InvalidOperationException>(LoginRecipients);
            config[roster] = FileInRoot("wildcard", System.Text.Encoding.UTF8.GetBytes("*@example.invalid"));
            Assert.Throws<InvalidOperationException>(LoginRecipients);
            config[roster] = FileInRoot("security", System.Text.Encoding.UTF8.GetBytes(Address));
            Assert.True(LoginRecipients()!.Allows(Address));
            Assert.False(LoginRecipients()!.Allows("other@example.invalid"));
            // Reuse the synthetic mTLS pair, keeping all three approvals independent.
            foreach (var setting in PublicSsoProtocolTests.Settings("Bamboo")) config[setting.Key] = setting.Value;
            config[PublicRegistrationController.EnabledConfiguration] = "true";
            const string clients = "Auth:PublicRegistration:ClientAllowlist";
            const string signup = PublicRegistrationRecipients.Key;
            PublicRegistrationRecipients? Registration() => PublicRegistrationRecipients.Validate(config, email, true, Issuer);
            config[clients] = "other-client";
            Assert.Null(Registration());
            config[clients] = AccountEmailLogin.OasisSharedWeb;
            Assert.Null(Registration());
            config[PublicSso.Key] = "BambooAndSales";
            Assert.Throws<InvalidOperationException>(Registration);
            config[PublicSso.Key] = "Bamboo";
            config[clients] = PublicWebClientRegistrationCommand.AccountWebClient;
            Assert.Throws<InvalidOperationException>(Registration);
            config[clients] = AccountEmailLogin.BambooWeb;
            Assert.Throws<InvalidOperationException>(Registration);
            config[signup] = config[roster];
            Assert.Throws<InvalidOperationException>(Registration);
            config[signup] = FileInRoot("duplicates", System.Text.Encoding.UTF8.GetBytes($"{Address}\n{Address}"));
            Assert.Throws<InvalidOperationException>(Registration);
            const string newcomer = "new@example.invalid";
            config[signup] = FileInRoot("signup", System.Text.Encoding.UTF8.GetBytes(newcomer));
            Assert.True(Registration()!.Allows(newcomer));
            Assert.False(Registration()!.Allows(Address));
            Assert.False(LoginRecipients()!.Allows(newcomer));
            Assert.Throws<InvalidOperationException>(() => PublicRegistrationRecipients.Validate(config, email, false, Issuer));
            config[PublicRegistrationController.EnabledConfiguration] = "false";
            Assert.Throws<InvalidOperationException>(Registration);
            config[PublicRegistrationController.EnabledConfiguration] = "true";
            File.SetUnixFileMode(config[signup]!, UnixFileMode.UserRead | UnixFileMode.GroupRead);
            Assert.Throws<InvalidOperationException>(Registration);
            config[NewEnvironmentDelivery.Detection] = "false";
            Assert.True(LoginRecipients()!.Allows(Address));
            File.SetUnixFileMode(config[roster]!, UnixFileMode.UserRead | UnixFileMode.GroupRead);
            Assert.Throws<InvalidOperationException>(LoginRecipients);
            Assert.Throws<InvalidOperationException>(() => Configure("Development"));
            Assert.Throws<InvalidOperationException>(() => Configure("Staging"));
            void Deny(string field, string? value) =>
                Assert.Throws<InvalidOperationException>(() => Configure("Production", field, value));
            Deny("TeamNotices:PublicPilot", "false");
            Deny("TeamNotices:RecipientsFile", null);
            Deny("TeamNotices:Url", "https://example.invalid");
            Deny("Email:NotifyTokenFile", mailToken);
            Deny("Email:NotifyServerCaFile", queueCa);
            Deny("Email:NotifyClientCertificateFile", null);
            Deny("Email:NotifyClientCertificatePasswordFile", queueToken);
            Deny("Email:NotifyTenantId", "account-test");
            Deny("Email:Transport", "Resend");
            Deny("Email:NotifyUrls", "https://notify.invalid,https://127.0.0.1:44411");
            Deny("Email:ApiKey", File.ReadAllText(queueToken));
            File.SetUnixFileMode(queueToken, UnixFileMode.UserRead | UnixFileMode.GroupRead);
            Deny("TeamNotices:TokenFile", queueToken);
        }
        finally { root.Delete(recursive: true); }
    }
}
