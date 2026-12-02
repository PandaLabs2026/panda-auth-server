using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Admin;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Authorization;

internal sealed class ApplicationRoleGrantWriter(PandaAuthDbContext db, AdminAuditWriter audit)
{
    internal enum Result { Saved, Ineligible, Conflict }

    public async Task<Result> ChangeAsync(RegisteredApplication application, string subject, string roleKey,
        bool granted, ClaimsPrincipal actor, string? ipAddress, CancellationToken ct)
    {
        var key = application.Key;
        var existing = await db.RegisteredApplicationRoleGrants.FindAsync([key, subject, roleKey], ct);
        if ((existing is not null) == granted) return Result.Saved;

        if (granted)
        {
            if (!await db.Users.AnyAsync(user => user.Id == subject && user.Status == UserStatus.Active && user.EmailConfirmed, ct))
                return Result.Ineligible;
            db.RegisteredApplicationRoleGrants.Add(new RegisteredApplicationRoleGrant
            {
                ApplicationKey = key, Subject = subject, RoleKey = roleKey,
            });
        }
        else
        {
            db.RegisteredApplicationRoleGrants.Remove(existing!);
        }

        application.Revision = Guid.NewGuid();
        try
        {
            await audit.RecordAsync(AdminAuditing.Entry(actor, AdminAuditAction.ApplicationSetRoleGrant,
                "application", key, new { subject, roleKey, previous = !granted, granted }, ipAddress), ct);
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
}
