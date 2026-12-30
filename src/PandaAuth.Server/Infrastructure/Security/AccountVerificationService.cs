using System.Security.Cryptography;
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Messaging;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;

namespace PandaAuth.Server.Infrastructure.Security;

public enum AccountVerificationError
{
    InvalidOrExpiredToken,
    TooManyAttempts,
    AccountUnavailable,
    EmailNotConfirmed,
    DuplicateEmail,
    InvalidTarget,
    PasswordPolicy,
    ConcurrentUpdate,
    DeliveryUnavailable,
}

public enum AccountSecurityEvent
{
    EmailConfirmed,
    EmailChanged,
    PasswordReset,
    AdminActivation,
    AdminEmailRecovery,
}

public sealed record AccountSecurityEventMetadata(
    AccountSecurityEvent Type,
    string SubjectId,
    string NormalizedTarget,
    DateTimeOffset OccurredAt);

public sealed record AccountVerificationResult(
    bool Succeeded,
    AccountVerificationError? Error = null,
    AccountSecurityEventMetadata? SecurityEvent = null)
{
    public static AccountVerificationResult Success(AccountSecurityEventMetadata? securityEvent = null)
        => new(true, SecurityEvent: securityEvent);

    public static AccountVerificationResult Fail(AccountVerificationError error)
        => new(false, error);
}

/// <summary>
/// Owns account email proofs and password recovery tokens. Plaintext tokens leave this service
/// only through the email port; persistence stores SHA-256 hashes and all mutations consume the
/// token in the same SaveChanges transaction as the account state transition.
/// </summary>
public sealed class AccountVerificationService(
    PandaAuthDbContext db,
    UserService users,
    IEmailSender emailSender,
    TimeProvider clock,
    IConfiguration? configuration = null,
    ILogger<AccountVerificationService>? logger = null)
{
    private bool Allows(PandaUser user, AccountAudience audience) =>
        AccountAdmission.Allows(user, audience, configuration);

    public const int TokenTtlMinutes = 20;
    public const int MaxAttempts = 5;

    public async Task<AccountVerificationResult> BeginEmailConfirmationAsync(
        string userId, CancellationToken cancellationToken = default)
    {
        var user = await users.FindByIdAsync(userId);
        if (user is null || user.Status != UserStatus.Active || user.EmailActivationPending || string.IsNullOrWhiteSpace(user.Email))
            return AccountVerificationResult.Fail(AccountVerificationError.AccountUnavailable);
        if (user.EmailConfirmed)
            return AccountVerificationResult.Success();

        if (await IsEmailIssuanceLimitedAsync(
                user.Id, AccountVerificationPurpose.EmailConfirmation,
                users.NormalizeEmail(user.Email)!, cancellationToken))
            return AccountVerificationResult.Success();

        var (_, token) = await IssueEmailVerificationAsync(
            user, AccountVerificationPurpose.EmailConfirmation, user.Email, cancellationToken);
        await emailSender.SendEmailConfirmationAsync(user.Email, token, cancellationToken);
        return AccountVerificationResult.Success();
    }

    public async Task<AccountVerificationResult> ConsumeEmailConfirmationAsync(
        string userId, string token, CancellationToken cancellationToken = default)
    {
        var user = await users.FindByIdAsync(userId);
        if (user is null || user.Status != UserStatus.Active || user.EmailActivationPending || string.IsNullOrWhiteSpace(user.Email))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        var normalizedTarget = users.NormalizeEmail(user.Email)!;
        var candidate = await FindEmailVerificationAsync(
            user.Id, AccountVerificationPurpose.EmailConfirmation, normalizedTarget, cancellationToken);
        var securityStamp = user.SecurityStamp;
        var verification = await VerifyAsync(candidate, token, securityStamp, cancellationToken);
        if (verification is not null)
            return verification;

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
        user = await users.FindByIdAsync(user.Id);
        if (user is null || user.Status != UserStatus.Active ||
            user.EmailActivationPending || user.SecurityStamp != securityStamp || user.NormalizedEmail != normalizedTarget ||
            !await TryConsumeEmailVerificationAsync(candidate!, clock.GetUtcNow(), cancellationToken))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        user.EmailConfirmed = true;
        var update = await users.UpdateAsync(user);
        if (!update.Succeeded)
            return MapAccountFailure(update, candidate!);
        await transaction.CommitAsync(cancellationToken);

        return AccountVerificationResult.Success(new(
            AccountSecurityEvent.EmailConfirmed, user.Id, normalizedTarget, clock.GetUtcNow()));
    }

    public async Task<AccountVerificationResult> BeginEmailChangeAsync(
        string userId, string newEmail, CancellationToken cancellationToken = default, bool totpVerified = false)
    {
        var user = await users.FindByIdAsync(userId);
        if (user is null || user.Status != UserStatus.Active)
            return AccountVerificationResult.Fail(AccountVerificationError.AccountUnavailable);
        if (!user.EmailConfirmed)
            return AccountVerificationResult.Fail(AccountVerificationError.EmailNotConfirmed);

        newEmail = newEmail.Trim();
        var normalizedTarget = users.NormalizeEmail(newEmail);
        if (string.IsNullOrWhiteSpace(normalizedTarget) || newEmail.Length > 256 ||
            !new EmailAddressAttribute().IsValid(newEmail))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidTarget);
        if (await users.Users.AnyAsync(
                candidate => candidate.Id != user.Id && candidate.NormalizedEmail == normalizedTarget,
                cancellationToken))
            return AccountVerificationResult.Fail(AccountVerificationError.DuplicateEmail);

        string token;
        var currentToken = totpVerified ? null : NewToken();
        await using (var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken))
        {
            await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
            if (string.IsNullOrWhiteSpace(user.Email) || normalizedTarget == user.NormalizedEmail ||
                totpVerified != await HasAuthenticatorAsync(userId, cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidTarget);

            // The current mailbox receives a proof even when the requested destination changes.
            if (await IsEmailIssuanceLimitedAsync(user.Id, AccountVerificationPurpose.EmailChange,
                    totpVerified ? normalizedTarget : null, cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.TooManyAttempts);

            (_, token) = await IssueEmailVerificationAsync(
                user, AccountVerificationPurpose.EmailChange, newEmail, cancellationToken, currentToken);
            await transaction.CommitAsync(cancellationToken);
        }
        if (currentToken is not null)
            await emailSender.SendCurrentEmailProofAsync(user.Email, currentToken, cancellationToken);
        await emailSender.SendEmailChangeConfirmationAsync(newEmail.Trim(), token, cancellationToken);
        return AccountVerificationResult.Success();
    }

    public async Task<AccountVerificationResult> ConsumeEmailChangeAsync(
        string userId, string newEmail, string token, CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task>? beforeCommit = null, string? currentToken = null)
    {
        var user = await users.FindByIdAsync(userId);
        if (user is null || user.Status != UserStatus.Active || !user.EmailConfirmed)
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        newEmail = newEmail.Trim();
        var normalizedTarget = users.NormalizeEmail(newEmail);
        if (string.IsNullOrWhiteSpace(normalizedTarget))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        var candidate = await FindEmailVerificationAsync(
            user.Id, AccountVerificationPurpose.EmailChange, normalizedTarget, cancellationToken);
        var enrolled = await HasAuthenticatorAsync(userId, cancellationToken);
        var proof = ChangeProof(token, enrolled ? null : currentToken ?? string.Empty);
        return await ConsumeEmailChangeProofAsync(user, candidate, newEmail, proof, beforeCommit, cancellationToken);
    }

    internal async Task<AccountVerificationResult> BeginAssistedEmailRecoveryAsync(
        string userId, string newEmail, CancellationToken cancellationToken = default)
    {
        newEmail = newEmail.Trim();
        if (newEmail.Length > BusinessInputLimits.Name || !new EmailAddressAttribute().IsValid(newEmail))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidTarget);
        var normalizedTarget = users.NormalizeEmail(newEmail)!;
        if (normalizedTarget.Length > BusinessInputLimits.Name)
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidTarget);

        string proof;
        await using (var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken))
        {
            await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
            var user = await users.FindByIdAsync(userId);
            if (user is not { Status: UserStatus.Active, EmailActivationPending: false } ||
                string.IsNullOrEmpty(user.SecurityStamp))
                return AccountVerificationResult.Fail(AccountVerificationError.AccountUnavailable);
            if (await users.Users.AnyAsync(candidate => candidate.Id != userId &&
                    candidate.NormalizedEmail == normalizedTarget, cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.DuplicateEmail);
            if (await IsEmailIssuanceLimitedAsync(userId, AccountVerificationPurpose.AdminEmailRecovery,
                    normalizedTarget, cancellationToken))
                return AccountVerificationResult.Success();

            var (id, token) = await IssueEmailVerificationAsync(user, AccountVerificationPurpose.AdminEmailRecovery,
                newEmail, cancellationToken);
            proof = $"{id:N}.{token}";
            await transaction.CommitAsync(cancellationToken);
        }

        var (subject, html) = EmailTemplates.AdminEmailRecovery(proof);
        try
        {
            await emailSender.SendAsync(newEmail, subject, html, cancellationToken);
            return AccountVerificationResult.Success();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger?.LogWarning("Unable to deliver the assisted email recovery proof for {UserId}.", userId);
            return AccountVerificationResult.Fail(AccountVerificationError.DeliveryUnavailable);
        }
    }

    internal async Task<AccountVerificationResult> ConsumeAssistedEmailRecoveryAsync(
        string newEmail, string proof, CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task>? beforeCommit = null)
    {
        if (proof.Length != 76 || proof[32] != '.' || !Guid.TryParseExact(proof.AsSpan(0, 32), "N", out var id))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        newEmail = newEmail.Trim();
        if (newEmail.Length > BusinessInputLimits.Name || !new EmailAddressAttribute().IsValid(newEmail))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        var normalizedTarget = users.NormalizeEmail(newEmail);
        var candidate = await db.EmailVerifications.SingleOrDefaultAsync(item => item.Id == id &&
            item.Purpose == AccountVerificationPurpose.AdminEmailRecovery && item.NormalizedTarget == normalizedTarget &&
            item.ConsumedAt == null, cancellationToken);
        var user = candidate is null ? null : await users.FindByIdAsync(candidate.SubjectId);
        if (user is not { Status: UserStatus.Active, EmailActivationPending: false } ||
            string.IsNullOrEmpty(user.SecurityStamp))
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        return await ConsumeEmailChangeProofAsync(user, candidate, newEmail, proof[33..], beforeCommit, cancellationToken);
    }

    private async Task<AccountVerificationResult> ConsumeEmailChangeProofAsync(PandaUser user,
        EmailVerification? candidate, string newEmail, string token, Func<string, CancellationToken, Task>? beforeCommit,
        CancellationToken cancellationToken)
    {
        var securityStamp = user.SecurityStamp;
        var verification = await VerifyAsync(candidate, token, securityStamp, cancellationToken);
        if (verification is not null)
            return verification;

        var assisted = candidate!.Purpose == AccountVerificationPurpose.AdminEmailRecovery;
        var userId = user.Id;
        string? oldEmail;
        await using (var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken))
        {
            await AccountSecurityTransaction.LockUserAsync(db, userId, cancellationToken);
            var current = await users.FindByIdAsync(userId);
            if (current is not { Status: UserStatus.Active, EmailActivationPending: false } ||
                (!assisted && !current.EmailConfirmed) || current.SecurityStamp != securityStamp ||
                !await TryConsumeEmailVerificationAsync(candidate, clock.GetUtcNow(), cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

            oldEmail = current.Email;
            current.Email = newEmail;
            current.EmailConfirmed = true;
            current.SecurityStamp = Guid.NewGuid().ToString();
            var update = await users.UpdateAsync(current);
            if (!update.Succeeded)
                return MapAccountFailure(update, candidate);
            if (beforeCommit is not null) await beforeCommit(current.Id, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }

        if (assisted && !string.IsNullOrEmpty(oldEmail) && !string.Equals(oldEmail, newEmail, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                await emailSender.SendEmailChangeNoticeAsync(oldEmail, cancellationToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger?.LogWarning("Unable to deliver the assisted email recovery notice for {UserId}.", userId);
            }
        }

        return AccountVerificationResult.Success(new(
            assisted ? AccountSecurityEvent.AdminEmailRecovery : AccountSecurityEvent.EmailChanged, userId,
            candidate.NormalizedTarget, clock.GetUtcNow()));
    }

    public Task<AccountVerificationResult> BeginPasswordResetAsync(
        string email, CancellationToken cancellationToken = default, AccountAudience audience = AccountAudience.Platform)
        => BeginPasswordProofAsync(email, PasswordResetFor(audience), audience, cancellationToken);

    internal Task<AccountVerificationResult> BeginActivationAsync(string email, CancellationToken cancellationToken = default)
        => BeginPasswordProofAsync(email, PasswordResetPurpose.AdminActivation, AccountAudience.Platform, cancellationToken);

    private async Task<AccountVerificationResult> BeginPasswordProofAsync(
        string email, PasswordResetPurpose purpose, AccountAudience audience, CancellationToken cancellationToken)
    {
        email = email.Trim();
        var normalizedTarget = users.NormalizeEmail(email) ?? string.Empty;
        var now = clock.GetUtcNow();
        // Same per-target issuance gate for known and unknown addresses; no enumeration via result.
        if (await db.PasswordResetRequests.AnyAsync(request =>
                request.Purpose == purpose && request.NormalizedTarget == normalizedTarget && request.CreatedAt > now.AddMinutes(-1),
                cancellationToken))
            return AccountVerificationResult.Success();
        if (await db.PasswordResetRequests.CountAsync(request =>
                request.Purpose == purpose && request.NormalizedTarget == normalizedTarget && request.CreatedAt > now.AddHours(-1),
                cancellationToken) >= 5)
            return AccountVerificationResult.Success();
        var user = await users.FindByEmailAsync(email);
        var eligible = user is not null && AllowsPasswordProof(user, audience, purpose);
        var token = NewToken();
        // Supersede every previous proof for this target in the issuance transaction.
        var previous = await db.PasswordResetRequests
            .Where(request => request.Purpose == purpose &&
                              request.NormalizedTarget == normalizedTarget && request.ConsumedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var request in previous)
            request.ConsumedAt = now;
        var proof = new PasswordResetRequest
        {
            Purpose = purpose,
            SubjectId = eligible ? user!.Id : null,
            NormalizedTarget = normalizedTarget,
            TokenHash = ProofHash(token, eligible ? user!.SecurityStamp : null),
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(TokenTtlMinutes),
        };
        db.PasswordResetRequests.Add(proof);
        await db.SaveChangesAsync(cancellationToken);

        if (eligible)
        {
            if (purpose == PasswordResetPurpose.AdminActivation)
            {
                try
                {
                    await emailSender.SendAdminActivationAsync(user!.Email!, token, proof.Id, cancellationToken);
                }
                catch (Exception error) when (error is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    // A rejected or unconfirmed delivery must not reveal which emails are pending activation.
                    logger?.LogWarning("Activation email delivery unconfirmed ({ErrorType})", error.GetType().Name);
                }
            }
            else
            {
                await emailSender.SendPasswordResetTokenAsync(user!.Email!, token, cancellationToken);
            }
        }

        // The result deliberately has the same shape for known, unknown and ineligible accounts.
        return AccountVerificationResult.Success();
    }

    public Task<AccountVerificationResult> ConsumePasswordResetAsync(
        string email, string token, string newPassword, CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task>? beforeCommit = null, AccountAudience audience = AccountAudience.Platform)
        => ConsumePasswordProofAsync(email, token, newPassword, PasswordResetFor(audience), audience, beforeCommit, cancellationToken);

    internal Task<AccountVerificationResult> ConsumeActivationAsync(
        string email, string token, string newPassword, CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task>? beforeCommit = null)
        => ConsumePasswordProofAsync(email, token, newPassword, PasswordResetPurpose.AdminActivation,
            AccountAudience.Platform, beforeCommit, cancellationToken);

    private static PasswordResetPurpose PasswordResetFor(AccountAudience audience)
        => audience == AccountAudience.Public ? PasswordResetPurpose.PublicPasswordReset : PasswordResetPurpose.PasswordReset;

    private bool AllowsPasswordProof(PandaUser user, AccountAudience audience, PasswordResetPurpose purpose)
        => user.Status == UserStatus.Active &&
            (purpose == PasswordResetPurpose.AdminActivation
                ? user.Audience is AccountAudience.Public or AccountAudience.Platform &&
                    user.EmailActivationPending && !user.EmailConfirmed
                : Allows(user, audience) && user.EmailConfirmed && !user.EmailActivationPending);

    private async Task<AccountVerificationResult> ConsumePasswordProofAsync(
        string email, string token, string newPassword, PasswordResetPurpose purpose, AccountAudience audience,
        Func<string, CancellationToken, Task>? beforeCommit, CancellationToken cancellationToken)
    {
        var normalizedTarget = users.NormalizeEmail(email.Trim()) ?? string.Empty;
        var candidate = await db.PasswordResetRequests
            .Where(request => request.Purpose == purpose &&
                              request.NormalizedTarget == normalizedTarget && request.ConsumedAt == null)
            .OrderByDescending(request => request.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);
        var subject = candidate?.SubjectId is { } subjectId ? await users.FindByIdAsync(subjectId) : null;
        var securityStamp = subject?.SecurityStamp;
        var verification = await VerifyAsync(candidate, token, securityStamp, cancellationToken);
        if (verification is not null)
            return verification;
        if (subject is null || candidate?.SubjectId is null)
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

        var passwordValidation = UserService.ValidatePassword(newPassword);
        if (!passwordValidation.Succeeded)
            return MapAccountFailure(passwordValidation, candidate);

        var consumedAt = clock.GetUtcNow();
        if (db.Database.IsRelational())
        {
            await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
            await AccountSecurityTransaction.LockUserAsync(db, candidate.SubjectId, cancellationToken);
            if (!await TryConsumePasswordResetAsync(candidate, consumedAt, cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

            var user = await users.FindByIdAsync(candidate.SubjectId);
            if (user is null || user.SecurityStamp != securityStamp || user.NormalizedEmail != normalizedTarget ||
                !AllowsPasswordProof(user, audience, purpose))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

            // Two independently issued proofs can race. A successful reset consumes all outstanding
            // proofs for the address before the account mutation commits.
            await db.PasswordResetRequests
                .Where(request => request.Purpose == purpose &&
                                  request.NormalizedTarget == normalizedTarget && request.ConsumedAt == null &&
                                  request.Id != candidate.Id)
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(request => request.ConsumedAt, consumedAt), cancellationToken);
            var update = await ReplacePasswordAfterProofAsync(user, purpose, newPassword);
            if (!update.Succeeded)
                return MapAccountFailure(update, candidate);
            if (beforeCommit is not null) await beforeCommit(user.Id, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        else
        {
            if (!await TryConsumePasswordResetAsync(candidate, consumedAt, cancellationToken))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

            var user = await users.FindByIdAsync(candidate.SubjectId);
            if (user is null || user.SecurityStamp != securityStamp || user.NormalizedEmail != normalizedTarget ||
                !AllowsPasswordProof(user, audience, purpose))
                return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);

            var outstanding = await db.PasswordResetRequests
                .Where(request => request.Purpose == purpose &&
                                  request.NormalizedTarget == normalizedTarget && request.ConsumedAt == null &&
                                  request.Id != candidate.Id)
                .ToListAsync(cancellationToken);
            foreach (var request in outstanding)
                request.ConsumedAt = consumedAt;
            var update = await ReplacePasswordAfterProofAsync(user, purpose, newPassword);
            if (!update.Succeeded)
                return MapAccountFailure(update, candidate);
            if (beforeCommit is not null) await beforeCommit(user.Id, cancellationToken);
        }

        return AccountVerificationResult.Success(new(
            purpose == PasswordResetPurpose.AdminActivation ? AccountSecurityEvent.AdminActivation : AccountSecurityEvent.PasswordReset,
            candidate.SubjectId, normalizedTarget, clock.GetUtcNow()));
    }

    private Task<AccountResult> ReplacePasswordAfterProofAsync(PandaUser user, PasswordResetPurpose purpose, string password)
    {
        if (purpose == PasswordResetPurpose.AdminActivation)
        {
            user.EmailConfirmed = true;
            user.EmailActivationPending = false;
            user.LockoutEnd = null;
            user.AccessFailedCount = 0;
        }
        return users.ReplacePasswordAsync(user, password);
    }

    private Task<bool> HasAuthenticatorAsync(string userId, CancellationToken cancellationToken) =>
        db.TotpFactors.AnyAsync(x => x.UserId == userId && x.RevokedAt == null && x.ConfirmedAt != null, cancellationToken);

    // A single stamp-bound record consumes both proofs atomically. Reject pre-upgrade single-mail proofs.
    internal static string ChangeProof(string token, string? currentToken) =>
        currentToken is null ? $"totp:{token}" : $"dual:{currentToken.Length}:{currentToken}:{token}";

    private async Task<(Guid Id, string Token)> IssueEmailVerificationAsync(
        PandaUser user,
        AccountVerificationPurpose purpose,
        string target,
        CancellationToken cancellationToken,
        string? currentToken = null)
    {
        var token = NewToken();
        var now = clock.GetUtcNow();
        var normalizedTarget = users.NormalizeEmail(target)!;
        var previous = await db.EmailVerifications
            .Where(item => item.SubjectId == user.Id && item.Purpose == purpose &&
                           item.ConsumedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var item in previous)
            item.ConsumedAt = now;

        var verification = new EmailVerification
        {
            Purpose = purpose,
            SubjectId = user.Id,
            NormalizedTarget = normalizedTarget,
            TokenHash = ProofHash(purpose == AccountVerificationPurpose.EmailChange
                ? ChangeProof(token, currentToken) : token, user.SecurityStamp),
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(TokenTtlMinutes),
        };
        db.EmailVerifications.Add(verification);
        await db.SaveChangesAsync(cancellationToken);
        return (verification.Id, token);
    }

    private async Task<bool> IsEmailIssuanceLimitedAsync(
        string subjectId, AccountVerificationPurpose purpose, string? normalizedTarget,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var query = db.EmailVerifications.Where(item =>
            item.SubjectId == subjectId && item.Purpose == purpose &&
            (normalizedTarget == null || item.NormalizedTarget == normalizedTarget));
        return await query.AnyAsync(item => item.CreatedAt > now.AddMinutes(-1), cancellationToken)
            || await query.CountAsync(item => item.CreatedAt > now.AddHours(-1), cancellationToken) >= 5;
    }

    private Task<EmailVerification?> FindEmailVerificationAsync(
        string subjectId,
        AccountVerificationPurpose purpose,
        string normalizedTarget,
        CancellationToken cancellationToken)
        => db.EmailVerifications
            .Where(item => item.SubjectId == subjectId && item.Purpose == purpose &&
                           item.NormalizedTarget == normalizedTarget && item.ConsumedAt == null)
            .OrderByDescending(item => item.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);

    private async Task<AccountVerificationResult?> VerifyAsync(
        EmailVerification? candidate, string token, string? securityStamp, CancellationToken cancellationToken)
    {
        if (candidate is null || candidate.ExpiresAt <= clock.GetUtcNow())
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        if (candidate.Attempts >= MaxAttempts)
            return AccountVerificationResult.Fail(AccountVerificationError.TooManyAttempts);
        if (TokenMatches(candidate.TokenHash, token, securityStamp))
            return null;

        if (!db.Database.IsRelational())
        {
            candidate.Attempts++;
            await db.SaveChangesAsync(cancellationToken);
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        }

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        var updated = await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE panda_email_verifications
            SET "Attempts" = "Attempts" + 1
            WHERE "Id" = {candidate.Id}
              AND "ConsumedAt" IS NULL
              AND "Attempts" < {MaxAttempts}
            """, cancellationToken);
        db.ChangeTracker.Clear();
        await transaction.CommitAsync(cancellationToken);
        if (updated == 0)
            return AccountVerificationResult.Fail(AccountVerificationError.TooManyAttempts);
        return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
    }

    private async Task<AccountVerificationResult?> VerifyAsync(
        PasswordResetRequest? candidate, string token, string? securityStamp, CancellationToken cancellationToken)
    {
        if (candidate is null || candidate.ExpiresAt <= clock.GetUtcNow())
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        if (candidate.Attempts >= MaxAttempts)
            return AccountVerificationResult.Fail(AccountVerificationError.TooManyAttempts);
        if (TokenMatches(candidate.TokenHash, token, securityStamp))
            return null;

        if (!db.Database.IsRelational())
        {
            candidate.Attempts++;
            await db.SaveChangesAsync(cancellationToken);
            return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
        }

        await using var transaction = await AccountSecurityTransaction.BeginAsync(db, cancellationToken);
        var updated = await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE panda_password_reset_requests
            SET "Attempts" = "Attempts" + 1
            WHERE "Id" = {candidate.Id}
              AND "ConsumedAt" IS NULL
              AND "Attempts" < {MaxAttempts}
            """, cancellationToken);
        db.ChangeTracker.Clear();
        await transaction.CommitAsync(cancellationToken);
        if (updated == 0)
            return AccountVerificationResult.Fail(AccountVerificationError.TooManyAttempts);
        return AccountVerificationResult.Fail(AccountVerificationError.InvalidOrExpiredToken);
    }

    private async Task<bool> TryConsumeEmailVerificationAsync(
        EmailVerification candidate, DateTimeOffset consumedAt, CancellationToken cancellationToken)
    {
        if (!db.Database.IsRelational())
        {
            candidate.ConsumedAt = consumedAt;
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }

        var updated = await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE panda_email_verifications
            SET "ConsumedAt" = {consumedAt}
            WHERE "Id" = {candidate.Id}
              AND "ConsumedAt" IS NULL
              AND "ExpiresAt" > {consumedAt}
              AND "Attempts" < {MaxAttempts}
            """, cancellationToken);
        db.ChangeTracker.Clear();
        return updated == 1;
    }

    private async Task<bool> TryConsumePasswordResetAsync(
        PasswordResetRequest candidate, DateTimeOffset consumedAt, CancellationToken cancellationToken)
    {
        if (!db.Database.IsRelational())
        {
            candidate.ConsumedAt = consumedAt;
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }

        var updated = await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE panda_password_reset_requests
            SET "ConsumedAt" = {consumedAt}
            WHERE "Id" = {candidate.Id}
              AND "ConsumedAt" IS NULL
              AND "ExpiresAt" > {consumedAt}
              AND "Attempts" < {MaxAttempts}
            """, cancellationToken);
        db.ChangeTracker.Clear();
        return updated == 1;
    }

    private AccountVerificationResult MapAccountFailure(
        AccountResult result, EmailVerification candidate)
    {
        db.ChangeTracker.Clear();
        return AccountVerificationResult.Fail(result.Errors.Any(error =>
            error.Code is "DuplicateEmail" or "DuplicateAccount")
                ? AccountVerificationError.DuplicateEmail
                : AccountVerificationError.ConcurrentUpdate);
    }

    private AccountVerificationResult MapAccountFailure(
        AccountResult result, PasswordResetRequest candidate)
    {
        db.ChangeTracker.Clear();
        return AccountVerificationResult.Fail(result.Errors.Any(error => error.Code == "PasswordPolicy")
            ? AccountVerificationError.PasswordPolicy
            : AccountVerificationError.ConcurrentUpdate);
    }

    private static string NewToken() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    // A proof only authenticates the account version present at issuance.
    private static string ProofHash(string token, string? securityStamp) =>
        VerificationHasher.TokenHash($"{token}:{securityStamp}");

    private static bool TokenMatches(string expectedHash, string token, string? securityStamp)
    {
        var actualHash = ProofHash(token, securityStamp);
        return CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(expectedHash), Convert.FromHexString(actualHash));
    }
}
