using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using PandaAuth.Server.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using Xunit;

namespace PandaAuth.Tests;

public sealed class NewEnvironmentNoticeTests
{
    [Fact]
    public void RecoveryRequiresPublicIssuerAndDedicatedHttpsNotify()
    {
        var options = new EmailOptions
        {
            Transport = "Notify", NotifyTenantId = "fixture", NotifyUrl = "https://notify.invalid",
            NotifyClientCertificateFile = "fixture-client", NotifyServerCaFile = "fixture-ca"
        };
        const string issuer = "https://auth.pandacloud.cc/";
        NotifyTransportHandler.ValidatePublicPair(options, true, issuer);
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, false, issuer));
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, true, "https://other.invalid/"));
        options.NotifyUrls = "https://notify.invalid,http://other.invalid";
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, true, issuer));
        options.NotifyUrls = "";
        options.NotifyTenantId = "account-test";
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, true, issuer));
        options.NotifyTenantId = "fixture";
        options.NotifyTokenFile = "development-token";
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, true, issuer));
        options.NotifyTokenFile = "";
        options.NotifyClientCertificateFile = "";
        Assert.Throws<InvalidOperationException>(() => NotifyTransportHandler.ValidatePublicPair(options, true, issuer));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Gateway : HttpMessageHandler
    {
        public readonly List<string> Requests = [];
        public string Status { get; set; } = "pending";
        private readonly Guid message = Guid.NewGuid();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(await request.Content!.ReadAsStringAsync(ct));
            if (Requests.Count == 1) return new(HttpStatusCode.ServiceUnavailable);
            if (Requests.Count == 2) throw new HttpRequestException("Receipt lost after acceptance.");
            return new(HttpStatusCode.Accepted)
            {
                Content = JsonContent.Create(new { messageId = message, status = Status, replayed = true })
            };
        }
    }

    [PostgresFact]
    public async Task FailedSignInRollsBackAndTheSameDecisionCanOnlyStageOnce()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        await using var scope = fixture.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "eligible@example.test", EmailConfirmed = true };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var keys = new EphemeralDataProtectionProvider();
        var clock = new Clock();
        var approved = new NewEnvironmentRecipients(new HashSet<string> { user.Email });
        var queue = new NewEnvironmentNotices(db, keys, clock, approved);
        var login = new NewEnvironmentLogin(db, queue, approved, keys, clock);
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("other.invalid");
        await login.CompleteAsync(context, user, false, () => Task.CompletedTask);
        context.Request.Host = new HostString("auth.pandacloud.cc");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            login.CompleteAsync(context, user, false, () => throw new InvalidOperationException("Account changed.")));
        Assert.False(await db.SecurityEvents.AnyAsync());
        Assert.False(await db.NewEnvironmentNotices.AnyAsync());
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));

        await login.CompleteAsync(context, user, false, () => Task.CompletedTask);
        await login.CompleteAsync(context, user, false, () => Task.CompletedTask);
        Assert.Single(await db.SecurityEvents.ToListAsync());
        Assert.Single(await db.NewEnvironmentNotices.ToListAsync());
    }

    [PostgresFact]
    public async Task CommittedDeliverySurvivesRestartAndNeverRetargetsOrRepeatsLogin()
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        var clock = new Clock();
        var keys = new EphemeralDataProtectionProvider();
        using var gateway = new Gateway();
        using var http = new HttpClient(gateway);
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrl = "https://notify.invalid", NotifyTenantId = "account-test", NotifyClientCertificateFile = "fixture"
        }), NullLogger<NotifyEmailSender>.Instance);
        const string address = "original@example.test";
        var user = new PandaUser { Email = address, EmailConfirmed = true };
        var addresses = new HashSet<string> { address, "changed@example.test" };
        var approved = new NewEnvironmentRecipients(addresses);
        var id = Guid.NewGuid();
        await using var control = fixture.Services.CreateAsyncScope();
        var db = control.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        db.Users.Add(user);
        var preference = new PublicAccountPreferences { UserId = user.Id, Language = "en" };
        db.PublicAccountPreferences.Add(preference);
        await db.SaveChangesAsync();

        async Task Record(Guid eventId, bool rollback = false)
        {
            await using var scope = fixture.Services.CreateAsyncScope();
            var store = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            await using var tx = await store.Database.BeginTransactionAsync();
            var queue = new NewEnvironmentNotices(store, keys, clock, approved);
            await queue.StageAsync(eventId, user.Id, default);
            await queue.StageAsync(eventId, user.Id, default);
            await store.SaveChangesAsync();
            if (rollback) await tx.RollbackAsync();
            else await tx.CommitAsync();
        }

        async Task<bool> Run()
        {
            await using var scope = fixture.Services.CreateAsyncScope();
            var store = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
            return await new NewEnvironmentNotices(store, keys, clock, approved).DeliverNextAsync(sender, default);
        }

        Assert.False(await Run());
        await Record(id, rollback: true);
        Assert.False(await Run());
        Assert.Empty(await db.SecurityEvents.ToListAsync());
        await Task.WhenAll(Record(id), Record(id));
        var staged = await db.NewEnvironmentNotices.AsNoTracking().SingleAsync();
        Assert.DoesNotContain(address, staged.ProtectedRecipient);
        var producer = new NewEnvironmentNotices(db, keys, clock, approved);
        await Assert.ThrowsAsync<InvalidOperationException>(() => producer.StageAsync(id, user.Id, default));
        await using (var tx = await db.Database.BeginTransactionAsync())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => producer.StageAsync(id, "other", default));
            await tx.RollbackAsync();
        }
        Assert.Empty(gateway.Requests);
        await Assert.ThrowsAsync<InvalidOperationException>(Run);
        Assert.False(await Run());
        preference.Language = "zh-CN";
        await db.SaveChangesAsync();
        clock.Now = clock.Now.AddMinutes(2);
        await Assert.ThrowsAsync<InvalidOperationException>(Run);
        clock.Now = clock.Now.AddMinutes(2);
        Assert.Single(await Task.WhenAll(Run(), Run()), result => result);
        await Record(id);
        Assert.False(await Run());
        Assert.Equal(3, gateway.Requests.Count);
        Assert.All(gateway.Requests, body => Assert.Equal(gateway.Requests[0], body));
        var payload = JsonSerializer.Deserialize<JsonElement>(gateway.Requests[0]);
        Assert.Equal("en", payload.GetProperty("locale").GetString());
        Assert.Equal($"auth-new-environment:{id:N}", payload.GetProperty("idempotencyKey").GetString());
        Assert.Single(await db.SecurityEvents.ToListAsync());
        var terminal = await db.NewEnvironmentNotices.AsNoTracking().SingleAsync();
        Assert.True(terminal.Accepted);
        Assert.Null(terminal.ProtectedRecipient);

        await Record(Guid.NewGuid());
        user.Email = "changed@example.test";
        await db.SaveChangesAsync();
        Assert.True(await Run());
        user.EmailConfirmed = false;
        await db.SaveChangesAsync();
        var unverified = Guid.NewGuid();
        await Record(unverified);
        user.EmailConfirmed = true;
        await db.SaveChangesAsync();
        await Record(unverified);
        Assert.False(await Run());
        Assert.Equal(3, gateway.Requests.Count);
        Assert.Equal(2, await db.NewEnvironmentNotices.CountAsync(n => n.Accepted == false && n.ProtectedRecipient == null));
        var withdrawn = Guid.NewGuid();
        await Record(withdrawn);
        addresses.Remove(user.Email!);
        Assert.True(await Run());
        Assert.False((await db.NewEnvironmentNotices.AsNoTracking().SingleAsync(n => n.EventId == withdrawn)).Accepted);
        Assert.Equal(3, gateway.Requests.Count);
        addresses.Add(user.Email!);
        foreach (var status in new[] { "expired", "failed", "rejected" })
        {
            gateway.Status = status;
            var terminalId = Guid.NewGuid();
            await Record(terminalId);
            var error = await Assert.ThrowsAsync<NotifyEmailSender.TerminalNotifyReplayException>(Run);
            Assert.Equal(status, error.Status);
            Assert.False(await Run());
            var held = await db.NewEnvironmentNotices.AsNoTracking().SingleAsync(x => x.EventId == terminalId);
            Assert.Null(held.AvailableAt);
            Assert.Null(held.Accepted);
            Assert.Null(held.ProtectedRecipient);
        }
        await db.SecurityEvents.ExecuteDeleteAsync();
        Assert.Empty(await db.NewEnvironmentNotices.ToListAsync());
    }
}
