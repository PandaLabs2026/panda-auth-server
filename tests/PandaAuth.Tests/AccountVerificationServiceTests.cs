using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using Xunit;

namespace PandaAuth.Tests;

public class AccountVerificationServiceTests
{
    internal sealed class FakeTimeProvider : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.Parse("2026-09-21T09:00:00Z");
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class RecordingEmailSender : IEmailSender
    {
        private static readonly Regex TokenPattern = new("[A-Za-z0-9_-]{43}", RegexOptions.Compiled);
        public ConcurrentQueue<(string Email, string Subject, string Body)> Messages { get; } = new();

        public Task SendPasswordResetNoticeAsync(string email, CancellationToken ct) => Task.CompletedTask;

        public bool FailDelivery { get; set; }

        public Task SendAsync(string email, string subject, string htmlBody, CancellationToken ct)
        {
            if (FailDelivery) throw new InvalidOperationException("test mail failure");
            Messages.Enqueue((email, subject, htmlBody));
            return Task.CompletedTask;
        }

        public string TakeToken()
        {
            Assert.True(Messages.TryDequeue(out var message));
            return Assert.Single(TokenPattern.Matches(message.Body).Select(match => match.Value));
        }
    }

    private sealed record TestHost(ServiceProvider Provider, FakeTimeProvider Time, RecordingEmailSender Email)
        : IAsyncDisposable
    {
        public async ValueTask DisposeAsync() => await Provider.DisposeAsync();
    }

    private static TestHost CreateHost()
    {
        var time = new FakeTimeProvider();
        var email = new RecordingEmailSender();
        var databaseName = Guid.NewGuid().ToString("N");
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(time);
        services.AddSingleton<IEmailSender>(email);
        services.AddDbContext<PandaAuthDbContext>(options =>
            options.UseInMemoryDatabase(databaseName));
        services.AddUserStore();
        services.AddScoped<AccountVerificationService>();
        return new TestHost(services.BuildServiceProvider(), time, email);
    }

    private static async Task<PandaUser> SeedUserAsync(
        IServiceProvider provider,
        string email = "user@example.com",
        bool emailConfirmed = true, AccountAudience audience = AccountAudience.Platform)
    {
        using var scope = provider.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var user = new PandaUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = emailConfirmed,
            Audience = audience,
        };
        Assert.True((await users.CreateAsync(user, "Strong!Pass123")).Succeeded);
        return user;
    }

    [Theory]
    [InlineData(AccountAudience.Platform, AccountAudience.Public)]
    [InlineData(AccountAudience.Public, AccountAudience.Platform)]
    public async Task PasswordRecoveryProofAndIssuanceStayInTheAccountAudience(
        AccountAudience audience, AccountAudience otherAudience)
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, audience: audience);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginPasswordResetAsync(user.Email!, audience: otherAudience);
        Assert.Empty(host.Email.Messages);
        await service.BeginPasswordResetAsync(user.Email!, audience: audience);
        var proof = host.Email.TakeToken();
        var wrong = await service.ConsumePasswordResetAsync(user.Email!, proof, "Strong!NewPass123", audience: otherAudience);
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, wrong.Error);
        Assert.True((await service.ConsumePasswordResetAsync(user.Email!, proof, "Strong!NewPass123", audience: audience)).Succeeded);
    }

    [Theory]
    [InlineData(AccountAudience.Public)]
    [InlineData(AccountAudience.Platform)]
    public async Task AdminInvitationActivatesOnlyItsPendingAccountAndConsumesItsOwnProof(AccountAudience audience)
    {
        await using var host = CreateHost();
        var invited = await SeedUserAsync(host.Provider, "invited@example.com", emailConfirmed: false, audience: audience);
        var legacy = await SeedUserAsync(host.Provider, "legacy@example.com", emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var account = (await users.FindByIdAsync(invited.Id))!;
        account.EmailActivationPending = true;
        Assert.True((await users.UpdateAsync(account)).Succeeded);

        Assert.False((await users.VerifyLoginAsync(account, "Strong!Pass123", true)).Succeeded);
        await service.BeginEmailConfirmationAsync(account.Id);
        await service.BeginPasswordResetAsync(account.Email!);
        await service.BeginActivationAsync(legacy.Email!);
        Assert.Empty(host.Email.Messages);

        await service.BeginActivationAsync(account.Email!);
        var proof = host.Email.TakeToken();
        Assert.False((await service.ConsumePasswordResetAsync(account.Email!, proof, "Activated!Pass123")).Succeeded);
        Assert.False((await service.ConsumeActivationAsync(legacy.Email!, proof, "Activated!Pass123")).Succeeded);
        Assert.True((await service.ConsumeActivationAsync(account.Email!, proof, "Activated!Pass123")).Succeeded);
        Assert.False((await service.ConsumeActivationAsync(account.Email!, proof, "Another!Pass123")).Succeeded);

        var activated = (await users.FindByIdAsync(invited.Id))!;
        Assert.Equal(invited.Id, activated.Id);
        Assert.Equal(audience, activated.Audience);
        Assert.True(activated.EmailConfirmed);
        Assert.False(activated.EmailActivationPending);
        Assert.True(await users.CheckPasswordAsync(activated, "Activated!Pass123"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AssistedEmailRecoveryPreservesCredentialsUntilTheReplacementIsVerified(bool emailConfirmed)
    {
        const string replacement = "replacement@example.test";
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: emailConfirmed);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var account = (await users.FindByIdAsync(user.Id))!;
        account.TwoFactorEnabled = true;
        Assert.True((await users.UpdateAsync(account)).Succeeded);

        Assert.True((await service.BeginAssistedEmailRecoveryAsync(account.Id, replacement)).Succeeded);
        Assert.True(host.Email.Messages.TryDequeue(out var mail));
        Assert.Equal(replacement, mail.Email);
        var proof = Assert.Single(System.Text.RegularExpressions.Regex.Matches(mail.Body, "[0-9a-f]{32}\\.[A-Za-z0-9_-]{43}")).Value;

        var before = (await users.FindByIdAsync(user.Id))!;
        Assert.Equal(user.Email, before.Email);
        Assert.Equal(emailConfirmed, before.EmailConfirmed);
        Assert.Equal(user.PasswordHash, before.PasswordHash);
        Assert.Equal(user.SecurityStamp, before.SecurityStamp);
        Assert.True(before.TwoFactorEnabled);
        Assert.False((await service.ConsumeAssistedEmailRecoveryAsync("other@example.test", proof)).Succeeded);
        Assert.False((await service.ConsumeEmailChangeAsync(user.Id, replacement, proof)).Succeeded);

        var recovered = await service.ConsumeAssistedEmailRecoveryAsync(replacement, proof);
        Assert.True(recovered.Succeeded);
        Assert.False((await service.ConsumeAssistedEmailRecoveryAsync(replacement, proof)).Succeeded);
        var after = (await users.FindByIdAsync(user.Id))!;
        Assert.Equal(replacement, after.Email);
        Assert.True(after.EmailConfirmed);
        Assert.True(after.TwoFactorEnabled);
        Assert.Equal(user.PasswordHash, after.PasswordHash);
        Assert.NotEqual(user.SecurityStamp, after.SecurityStamp);
    }

    [Fact]
    public async Task AssistedEmailRecoveryReportsFailedDeliveryWithoutChangingTheAccount()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        host.Email.FailDelivery = true;

        var outcome = await service.BeginAssistedEmailRecoveryAsync(user.Id, "unavailable@example.test");

        Assert.Equal(AccountVerificationError.DeliveryUnavailable, outcome.Error);
        var persisted = (await scope.ServiceProvider.GetRequiredService<UserService>().FindByIdAsync(user.Id))!;
        Assert.Equal(user.Email, persisted.Email);
        Assert.Equal(user.SecurityStamp, persisted.SecurityStamp);
        Assert.Equal(user.PasswordHash, persisted.PasswordHash);
        Assert.Empty(host.Email.Messages);
    }

    [Fact]
    public async Task EmailConfirmationToken_CannotBeUsedForEmailChange()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        Assert.True((await service.BeginEmailConfirmationAsync(user.Id)).Succeeded);
        var token = host.Email.TakeToken();

        var wrongPurpose = await service.ConsumeEmailChangeAsync(user.Id, "new@example.com", token);
        Assert.False(wrongPurpose.Succeeded);
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, wrongPurpose.Error);
        Assert.True((await service.ConsumeEmailConfirmationAsync(user.Id, token)).Succeeded);
    }

    [Fact]
    public async Task Issuance_StoresOnlyTokenHash_WithPurposeSubjectTargetAndExpiry()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();

        await service.BeginEmailConfirmationAsync(user.Id);
        var token = host.Email.TakeToken();
        var row = Assert.Single(await db.EmailVerifications.AsNoTracking().ToListAsync());

        Assert.Equal(AccountVerificationPurpose.EmailConfirmation, row.Purpose);
        Assert.Equal(user.Id, row.SubjectId);
        Assert.Equal("USER@EXAMPLE.COM", row.NormalizedTarget);
        Assert.Equal(VerificationHasher.TokenHash($"{token}:{user.SecurityStamp}"), row.TokenHash);
        Assert.NotEqual(token, row.TokenHash);
        Assert.Equal(host.Time.Now.AddMinutes(AccountVerificationService.TokenTtlMinutes), row.ExpiresAt);
        Assert.DoesNotContain(token, row.GetType().GetProperties()
            .Where(property => property.PropertyType == typeof(string))
            .Select(property => property.GetValue(row) as string));
    }

    [Fact]
    public async Task ExpiredPasswordResetToken_IsRejected()
    {
        await using var host = CreateHost();
        await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginPasswordResetAsync("user@example.com");
        var token = host.Email.TakeToken();

        host.Time.Now = host.Time.Now.AddMinutes(AccountVerificationService.TokenTtlMinutes + 1);
        var result = await service.ConsumePasswordResetAsync(
            "user@example.com", token, "NewStrong!Pass456");

        Assert.False(result.Succeeded);
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, result.Error);
    }

    [Fact]
    public async Task PasswordResetToken_IsSingleUse_AndRotatesSecurityStamp()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        var stampBefore = user.SecurityStamp;
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        await service.BeginPasswordResetAsync("user@example.com");
        var token = host.Email.TakeToken();

        var first = await service.ConsumePasswordResetAsync(
            "USER@example.com", token, "NewStrong!Pass456");
        var replay = await service.ConsumePasswordResetAsync(
            "user@example.com", token, "Another!Pass789");
        var reloaded = await users.FindByIdAsync(user.Id);

        Assert.True(first.Succeeded);
        Assert.Equal(AccountSecurityEvent.PasswordReset, first.SecurityEvent?.Type);
        Assert.False(replay.Succeeded);
        Assert.NotEqual(stampBefore, reloaded!.SecurityStamp);
        Assert.True(await users.CheckPasswordAsync(reloaded, "NewStrong!Pass456"));
        Assert.False(await users.CheckPasswordAsync(reloaded, "Another!Pass789"));
    }

    [Fact]
    public async Task ConcurrentEmailConfirmation_AllowsExactlyOneConsumer()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using (var issueScope = host.Provider.CreateScope())
        {
            await issueScope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                .BeginEmailConfirmationAsync(user.Id);
        }
        var token = host.Email.TakeToken();

        using var firstScope = host.Provider.CreateScope();
        using var secondScope = host.Provider.CreateScope();
        var results = await Task.WhenAll(
            firstScope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                .ConsumeEmailConfirmationAsync(user.Id, token),
            secondScope.ServiceProvider.GetRequiredService<AccountVerificationService>()
                .ConsumeEmailConfirmationAsync(user.Id, token));

        Assert.Single(results, result => result.Succeeded);
        Assert.Single(results, result => !result.Succeeded);
    }

    [Fact]
    public async Task UnknownAndUnconfirmedPasswordResetRequests_ReturnSameNeutralResult()
    {
        await using var host = CreateHost();
        await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        var unconfirmed = await service.BeginPasswordResetAsync("user@example.com");
        var unknown = await service.BeginPasswordResetAsync("missing@example.com");

        Assert.True(unconfirmed.Succeeded);
        Assert.True(unknown.Succeeded);
        Assert.Null(unconfirmed.Error);
        Assert.Null(unknown.Error);
        Assert.Empty(host.Email.Messages);
        Assert.Equal(2, await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>()
            .PasswordResetRequests.CountAsync());
    }

    [Fact]
    public async Task RepeatedPasswordResetRequest_StaysNeutralWithoutIssuingAgainWithinOneMinute()
    {
        await using var host = CreateHost();
        await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        var first = await service.BeginPasswordResetAsync("user@example.com");
        var second = await service.BeginPasswordResetAsync("USER@example.com");

        Assert.True(first.Succeeded);
        Assert.True(second.Succeeded);
        Assert.Single(host.Email.Messages);
        Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>()
            .PasswordResetRequests.CountAsync());
    }

    [Fact]
    public async Task NewPasswordResetToken_RevokesEarlierTokenEvenAfterNewestIsUsed()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();

        await service.BeginPasswordResetAsync("user@example.com");
        var firstToken = host.Email.TakeToken();
        host.Time.Now = host.Time.Now.AddMinutes(2);
        await service.BeginPasswordResetAsync("user@example.com");
        var secondToken = host.Email.TakeToken();

        Assert.True((await service.ConsumePasswordResetAsync(
            "user@example.com", secondToken, "NewStrong!Pass456")).Succeeded);
        Assert.False((await service.ConsumePasswordResetAsync(
            "user@example.com", firstToken, "Another!Pass789")).Succeeded);
        Assert.True(await users.CheckPasswordAsync((await users.FindByIdAsync(user.Id))!, "NewStrong!Pass456"));
    }

    [Fact]
    public async Task RepeatedEmailConfirmation_DoesNotSendOrIssueAgainWithinOneMinute()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        Assert.True((await service.BeginEmailConfirmationAsync(user.Id)).Succeeded);
        Assert.True((await service.BeginEmailConfirmationAsync(user.Id)).Succeeded);

        Assert.Single(host.Email.Messages);
        Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>()
            .EmailVerifications.CountAsync());
    }

    [Fact]
    public async Task EmailChange_RequiresConfirmedSourceAndLeavesAddressUnchangedUntilProof()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        var rejected = await service.BeginEmailChangeAsync(user.Id, "new@example.com");
        Assert.Equal(AccountVerificationError.EmailNotConfirmed, rejected.Error);
        Assert.Empty(host.Email.Messages);
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var tracked = (await users.FindByIdAsync(user.Id))!;
        tracked.EmailConfirmed = true;
        Assert.True((await users.UpdateAsync(tracked)).Succeeded);

        Assert.True((await service.BeginEmailChangeAsync(user.Id, "new@example.com")).Succeeded);
        Assert.Equal("user@example.com", (await users.FindByIdAsync(user.Id))!.Email);
        var current = host.Email.TakeToken();
        var token = host.Email.TakeToken();
        Assert.NotEqual(current, token);
        Assert.False((await service.ConsumeEmailChangeAsync(user.Id, "new@example.com", token)).Succeeded);
        Assert.False((await service.ConsumeEmailChangeAsync(user.Id, "new@example.com", current, currentToken: token)).Succeeded);
        Assert.Equal("user@example.com", (await users.FindByIdAsync(user.Id))!.Email);
        Assert.True((await service.ConsumeEmailChangeAsync(user.Id, "new@example.com", token, currentToken: current)).Succeeded);
        Assert.Equal("new@example.com", (await users.FindByIdAsync(user.Id))!.Email);
    }

    [Fact]
    public async Task PasswordResetProofIssuedBeforeAnEmailRoundTripStaysInvalid()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();

        await service.BeginPasswordResetAsync("user@example.com");
        var reset = host.Email.TakeToken();
        await service.BeginEmailChangeAsync(user.Id, "new@example.com");
        var originalProof = host.Email.TakeToken();
        Assert.True((await service.ConsumeEmailChangeAsync(
            user.Id, "new@example.com", host.Email.TakeToken(), currentToken: originalProof)).Succeeded);
        host.Time.Now = host.Time.Now.AddMinutes(2);
        await service.BeginEmailChangeAsync(user.Id, "user@example.com");
        var replacementProof = host.Email.TakeToken();
        Assert.True((await service.ConsumeEmailChangeAsync(
            user.Id, "user@example.com", host.Email.TakeToken(), currentToken: replacementProof)).Succeeded);

        var outcome = await service.ConsumePasswordResetAsync(
            "user@example.com", reset, "NewStrong!Pass456");
        Assert.False(outcome.Succeeded);
        Assert.Equal(AccountVerificationError.InvalidOrExpiredToken, outcome.Error);
    }

    [Fact]
    public async Task FiveWrongAttempts_BlockTheCorrectToken()
    {
        await using var host = CreateHost();
        await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginPasswordResetAsync("user@example.com");
        var token = host.Email.TakeToken();

        for (var attempt = 0; attempt < AccountVerificationService.MaxAttempts; attempt++)
        {
            var wrong = await service.ConsumePasswordResetAsync(
                "user@example.com", $"wrong-{attempt}", "NewStrong!Pass456");
            Assert.False(wrong.Succeeded);
        }

        var blocked = await service.ConsumePasswordResetAsync(
            "user@example.com", token, "NewStrong!Pass456");
        Assert.False(blocked.Succeeded);
        Assert.Equal(AccountVerificationError.TooManyAttempts, blocked.Error);
    }

    [Fact]
    public async Task Retention_RemovesExpiredTokensButKeepsActiveTokens()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider, emailConfirmed: false);
        using var scope = host.Provider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginEmailConfirmationAsync(user.Id);
        await service.BeginPasswordResetAsync("missing@example.com");
        db.EmailVerifications.Add(new EmailVerification
        {
            SubjectId = user.Id,
            NormalizedTarget = "USER@EXAMPLE.COM",
            TokenHash = "expired-email",
            CreatedAt = host.Time.Now.AddDays(-3),
            ExpiresAt = host.Time.Now.AddDays(-3).AddMinutes(20),
        });
        db.PasswordResetRequests.Add(new PasswordResetRequest
        {
            NormalizedTarget = "OLD@EXAMPLE.COM",
            TokenHash = "expired-reset",
            CreatedAt = host.Time.Now.AddDays(-3),
            ExpiresAt = host.Time.Now.AddDays(-3).AddMinutes(20),
        });
        await db.SaveChangesAsync();

        var removed = await LoginLogRetentionService.PurgeAccountVerificationTokensAsync(
            db, host.Time.Now, CancellationToken.None);

        Assert.Equal(2, removed);
        Assert.Single(await db.EmailVerifications.ToListAsync());
        Assert.Single(await db.PasswordResetRequests.ToListAsync());
    }

    [Fact]
    public async Task DuplicateEmailAtConsumption_DoesNotLeakRejectedChangesIntoLaterSave()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginEmailChangeAsync(user.Id, "taken@example.com");
        var current = host.Email.TakeToken();
        var token = host.Email.TakeToken();
        await SeedUserAsync(host.Provider, "taken@example.com");

        var rejected = await service.ConsumeEmailChangeAsync(user.Id, "taken@example.com", token, currentToken: current);
        Assert.Equal(AccountVerificationError.DuplicateEmail, rejected.Error);
        await scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>().SaveChangesAsync();
        using var read = host.Provider.CreateScope();
        var persisted = await read.ServiceProvider.GetRequiredService<UserService>().FindByIdAsync(user.Id);
        Assert.Equal("user@example.com", persisted!.Email);
        Assert.Equal(user.SecurityStamp, persisted.SecurityStamp);
    }

    [Fact]
    public async Task NewEmailChange_SupersedesPendingProofForAnotherTarget()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginEmailChangeAsync(user.Id, "first@example.com");
        var firstCurrent = host.Email.TakeToken();
        var first = host.Email.TakeToken();
        var throttled = await service.BeginEmailChangeAsync(user.Id, "another@example.com");
        Assert.Equal(AccountVerificationError.TooManyAttempts, throttled.Error);
        Assert.Empty(host.Email.Messages);
        host.Time.Now = host.Time.Now.AddMinutes(2);
        await service.BeginEmailChangeAsync(user.Id, "second@example.com");
        var secondCurrent = host.Email.TakeToken();
        var second = host.Email.TakeToken();

        Assert.False((await service.ConsumeEmailChangeAsync(user.Id, "second@example.com", second, currentToken: firstCurrent)).Succeeded);
        Assert.True((await service.ConsumeEmailChangeAsync(user.Id, "second@example.com", second, currentToken: secondCurrent)).Succeeded);
        Assert.False((await service.ConsumeEmailChangeAsync(user.Id, "first@example.com", first, currentToken: firstCurrent)).Succeeded);
    }

    [Theory]
    [InlineData("not-an-email")]
    [InlineData("name@example.com\r\nBcc:other@example.com")]
    public async Task InvalidEmailChangeTarget_IsRejectedWithoutIssuing(string target)
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        Assert.Equal(AccountVerificationError.InvalidTarget,
            (await service.BeginEmailChangeAsync(user.Id, target)).Error);
        Assert.Empty(host.Email.Messages);
    }

    [Fact]
    public async Task EmailChange_TrimsTargetConsistentlyForIssuanceAndConsumption()
    {
        await using var host = CreateHost();
        var user = await SeedUserAsync(host.Provider);
        using var scope = host.Provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await service.BeginEmailChangeAsync(user.Id, " new@example.com ");
        var currentProof = host.Email.TakeToken();
        Assert.True((await service.ConsumeEmailChangeAsync(
            user.Id, " new@example.com ", host.Email.TakeToken(), currentToken: currentProof)).Succeeded);
    }
}
