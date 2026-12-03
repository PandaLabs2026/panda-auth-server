using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Features.ApplicationQualifications;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Authorization;

internal sealed class ApplicationRoleGrantWriter(PandaAuthDbContext db, AdminAuditWriter audit,
    ApplicationQualificationClient? qualifications = null)
{
    internal enum Result { Saved, Ineligible, QualificationRequired, QualificationChanged, QualificationUnavailable, Conflict }

    public async Task<Result> ChangeAsync(RegisteredApplication application, string subject, string roleKey,
        bool granted, ClaimsPrincipal actor, string? ipAddress, CancellationToken ct, Guid? expectedQualificationId = null)
    {
        var key = application.Key;
        var existing = await db.RegisteredApplicationRoleGrants.FindAsync([key, subject, roleKey], ct);
        var previous = existing is not null;
        var previousQualificationId = existing?.QualificationId;
        Guid? qualificationId = null;
        if (granted)
        {
            var binding = qualifications?.ForRole(key, roleKey);
            if (binding is null && expectedQualificationId is not null)
                return Result.QualificationChanged;
            if (binding is null && existing is not null)
                return existing.QualificationId is null ? Result.Saved : Result.QualificationUnavailable;
            if (!await EligibleAsync(subject, ct)) return Result.Ineligible;

            string? provider = null;
            if (binding is not null)
            {
                if (actor.GetClaims(Claims.Issuer) is not [var issuer] || issuer != qualifications!.Issuer ||
                    !await db.RegisteredApplicationRoles.AnyAsync(role => role.ApplicationKey == key
                        && role.RoleKey == roleKey && role.Protected, ct))
                    return Result.QualificationRequired;

                var lookup = await qualifications.FindAsync(binding, subject, ct);
                if (lookup.Status != ApplicationQualificationClient.Status.Available)
                    return lookup.Status == ApplicationQualificationClient.Status.NotEligible
                        ? Result.QualificationRequired : Result.QualificationUnavailable;
                if (expectedQualificationId is { } expected && lookup.Id != expected)
                    return Result.QualificationChanged;
                if (!await EligibleAsync(subject, ct)) return Result.Ineligible;

                qualificationId = lookup.Id;
                provider = qualifications.Fingerprint(binding);
                if (existing?.QualificationId == qualificationId && existing?.QualificationProvider == provider)
                    return Result.Saved;
            }

            if (existing is null)
            {
                existing = new RegisteredApplicationRoleGrant { ApplicationKey = key, Subject = subject, RoleKey = roleKey };
                db.RegisteredApplicationRoleGrants.Add(existing);
            }
            existing.QualificationId = qualificationId;
            existing.QualificationProvider = provider;
        }
        else
        {
            if (existing is null) return Result.Saved;
            db.RegisteredApplicationRoleGrants.Remove(existing);
        }

        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(actor, AdminAuditAction.ApplicationSetRoleGrant,
                "application", key, new { subject, roleKey, previous, granted, previousQualificationId, qualificationId }, ipAddress), ct);
            return Result.Saved;
        }
        catch (DbUpdateConcurrencyException)
        {
            return Result.Conflict;
        }
        catch (DbUpdateException error) when (error.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: RegisteredApplicationRoleGrant.PrimaryKey }
            or PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation, TableName: "panda_application_role_grants" })
        {
            return Result.Conflict;
        }
    }
    private Task<bool> EligibleAsync(string subject, CancellationToken ct) =>
        db.Users.AnyAsync(user => user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed, ct);
}
