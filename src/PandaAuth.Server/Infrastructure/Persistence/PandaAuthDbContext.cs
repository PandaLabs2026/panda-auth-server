using Microsoft.EntityFrameworkCore;
using PandaAuth.Server.Domain;

namespace PandaAuth.Server.Infrastructure.Persistence;

public class PandaAuthDbContext(DbContextOptions<PandaAuthDbContext> options)
    : DbContext(options)
{
    public DbSet<PandaUser> Users => Set<PandaUser>();
    public DbSet<UserProfile> UserProfiles => Set<UserProfile>();
    public DbSet<ProfileOrganizationVisibility> ProfileOrganizationVisibilities => Set<ProfileOrganizationVisibility>();
    public DbSet<ProfileAvatar> ProfileAvatars => Set<ProfileAvatar>();
    public DbSet<ProfileContactChallenge> ProfileContactChallenges => Set<ProfileContactChallenge>();
    public DbSet<ProfileRateLimit> ProfileRateLimits => Set<ProfileRateLimit>();
    internal DbSet<RegisteredApplication> RegisteredApplications => Set<RegisteredApplication>();
    internal DbSet<RegisteredApplicationBinding> RegisteredApplicationBindings => Set<RegisteredApplicationBinding>();
    internal DbSet<RegisteredApplicationAdministrator> RegisteredApplicationAdministrators => Set<RegisteredApplicationAdministrator>();
    internal DbSet<RegisteredApplicationRole> RegisteredApplicationRoles => Set<RegisteredApplicationRole>();
    internal DbSet<RegisteredApplicationRoleResource> RegisteredApplicationRoleResources => Set<RegisteredApplicationRoleResource>();
    internal DbSet<RegisteredApplicationRoleDelegation> RegisteredApplicationRoleDelegations => Set<RegisteredApplicationRoleDelegation>();
    internal DbSet<RegisteredApplicationRoleGrant> RegisteredApplicationRoleGrants => Set<RegisteredApplicationRoleGrant>();
    public DbSet<PandaRole> Roles => Set<PandaRole>();
    public DbSet<PandaUserRole> UserRoles => Set<PandaUserRole>();
    public DbSet<LoginLog> LoginLogs => Set<LoginLog>();

    public DbSet<AdminAuditLog> AdminAuditLogs => Set<AdminAuditLog>();

    public DbSet<AdminNotificationCursor> AdminNotificationCursors => Set<AdminNotificationCursor>();

    public DbSet<SecurityEvent> SecurityEvents => Set<SecurityEvent>();

    public DbSet<SessionRevocation> SessionRevocations => Set<SessionRevocation>();

    public DbSet<PandaUserClaim> UserClaims => Set<PandaUserClaim>();

    public DbSet<PandaRoleClaim> RoleClaims => Set<PandaRoleClaim>();

    public DbSet<ExternalIdentity> ExternalIdentities => Set<ExternalIdentity>();


    public DbSet<EmailVerification> EmailVerifications => Set<EmailVerification>();

    public DbSet<PasswordResetRequest> PasswordResetRequests => Set<PasswordResetRequest>();

    public DbSet<SigningKeyRecord> SigningKeys => Set<SigningKeyRecord>();


    internal DbSet<TenantTotpPolicy> TenantTotpPolicies => Set<TenantTotpPolicy>();

    public DbSet<MfaTotpFactor> TotpFactors => Set<MfaTotpFactor>();

    public DbSet<MfaRecoveryEvent> MfaRecoveryEvents => Set<MfaRecoveryEvent>();

    public DbSet<MfaRecoveryCode> MfaRecoveryCodes => Set<MfaRecoveryCode>();

    public DbSet<MfaChallenge> MfaChallenges => Set<MfaChallenge>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<TenantTotpPolicy>(entity =>
        {
            entity.ToTable("panda_tenant_totp_policy", table =>
            {
                table.HasCheckConstraint("CK_tenant_totp_singleton", """ "Id" = 1 """);
                table.HasCheckConstraint("CK_tenant_totp_state", """
                    ("Mode" = 0 AND "Tenant" IS NULL AND "Revision" = 0)
                    OR ("Mode" IN (1, 2) AND "Tenant" IS NOT NULL AND length("Tenant") = 5
                        AND "Tenant" ~ '^t[0-9]{4}$' AND "Revision" > 0)
                    """);
            });
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).ValueGeneratedNever();
            entity.Property(x => x.Tenant).HasMaxLength(5);
            entity.Property(x => x.Revision).IsConcurrencyToken();
            entity.HasData(new TenantTotpPolicy());
        });

        builder.Entity<RegisteredApplication>(entity =>
        {
            entity.ToTable("panda_registered_applications", table =>
                table.HasCheckConstraint("CK_registered_application_status", """ "Status" IN ('draft', 'enabled', 'disabled') """));
            entity.HasKey(x => x.Key).HasName(RegisteredApplication.PrimaryKey);
            entity.Property(x => x.Key).HasMaxLength(63);
            entity.Property(x => x.DisplayName).HasMaxLength(100);
            entity.Property(x => x.AdminUrl).HasMaxLength(2048);
            entity.Property(x => x.Status).HasMaxLength(16);
            entity.Property(x => x.Revision).IsConcurrencyToken();
        });

        builder.Entity<RegisteredApplicationBinding>(entity =>
        {
            entity.ToTable("panda_application_bindings", table =>
                table.HasCheckConstraint("CK_application_binding_kind", """
                    ("Kind" = 'client' AND "ClientRecordId" IS NOT NULL)
                    OR ("Kind" = 'resource' AND "ClientRecordId" IS NULL)
                    """));
            entity.HasKey(x => new { x.Kind, x.Identifier }).HasName(RegisteredApplicationBinding.PrimaryKey);
            entity.HasAlternateKey(x => new { x.ApplicationKey, x.Kind, x.Identifier });
            entity.Property(x => x.Kind).HasMaxLength(16);
            entity.Property(x => x.Identifier).HasMaxLength(512);
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.HasOne<RegisteredApplication>().WithMany().HasForeignKey(x => x.ApplicationKey);
        });

        builder.Entity<RegisteredApplicationAdministrator>(entity =>
        {
            entity.ToTable("panda_application_administrators");
            entity.HasKey(x => new { x.ApplicationKey, x.Subject }).HasName(RegisteredApplicationAdministrator.PrimaryKey);
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.Property(x => x.Subject).HasMaxLength(450);
            entity.HasOne<RegisteredApplication>().WithMany().HasForeignKey(x => x.ApplicationKey);
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.Subject);
        });

        builder.Entity<RegisteredApplicationRole>(entity =>
        {
            entity.ToTable("panda_application_roles");
            entity.HasKey(x => new { x.ApplicationKey, x.RoleKey }).HasName(RegisteredApplicationRole.PrimaryKey);
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.Property(x => x.RoleKey).HasMaxLength(63);
            entity.Property(x => x.DisplayName).HasMaxLength(100);
            entity.Property(x => x.Description).HasMaxLength(300);
            entity.HasOne<RegisteredApplication>().WithMany().HasForeignKey(x => x.ApplicationKey);
        });

        builder.Entity<RegisteredApplicationRoleResource>(entity =>
        {
            entity.ToTable("panda_application_role_resources", table =>
                table.HasCheckConstraint("CK_application_role_resource_kind", """ "Kind" = 'resource' """));
            entity.HasKey(x => new { x.ApplicationKey, x.RoleKey, x.Audience });
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.Property(x => x.RoleKey).HasMaxLength(63);
            entity.Property(x => x.Audience).HasMaxLength(512);
            entity.Property(x => x.Kind).HasMaxLength(16);
            entity.HasOne<RegisteredApplicationRole>().WithMany(x => x.Resources)
                .HasForeignKey(x => new { x.ApplicationKey, x.RoleKey });
            entity.HasOne<RegisteredApplicationBinding>().WithMany()
                .HasForeignKey(x => new { x.ApplicationKey, x.Kind, Identifier = x.Audience })
                .HasPrincipalKey(x => new { x.ApplicationKey, x.Kind, x.Identifier })
                .HasConstraintName(RegisteredApplicationRoleResource.BindingForeignKey)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<RegisteredApplicationRoleDelegation>(entity =>
        {
            entity.ToTable("panda_application_role_delegations");
            entity.HasKey(x => new { x.ApplicationKey, x.Subject, x.RoleKey }).HasName(RegisteredApplicationRoleDelegation.PrimaryKey);
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.Property(x => x.Subject).HasMaxLength(450);
            entity.Property(x => x.RoleKey).HasMaxLength(63);
            entity.HasOne<RegisteredApplicationAdministrator>().WithMany()
                .HasForeignKey(x => new { x.ApplicationKey, x.Subject });
            entity.HasOne<RegisteredApplicationRole>().WithMany()
                .HasForeignKey(x => new { x.ApplicationKey, x.RoleKey });
        });

        builder.Entity<RegisteredApplicationRoleGrant>(entity =>
        {
            entity.ToTable("panda_application_role_grants", table => table.HasCheckConstraint(
                "CK_application_role_grant_qualification", """ ("QualificationId" IS NULL) = ("QualificationProvider" IS NULL) """));
            entity.HasKey(x => new { x.ApplicationKey, x.Subject, x.RoleKey }).HasName(RegisteredApplicationRoleGrant.PrimaryKey);
            entity.Property(x => x.ApplicationKey).HasMaxLength(63);
            entity.Property(x => x.RoleKey).HasMaxLength(63);
            entity.Property(x => x.Subject).HasMaxLength(450);
            entity.Property(x => x.QualificationProvider).HasMaxLength(64);
            entity.HasOne<RegisteredApplicationRole>().WithMany()
                .HasForeignKey(x => new { x.ApplicationKey, x.RoleKey })
                .HasConstraintName("FK_application_role_grant_role");
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.Subject)
                .HasConstraintName("FK_application_role_grant_subject");
        });

        builder.Entity<PandaUser>(entity =>
        {
            entity.ToTable("panda_users");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserName).HasMaxLength(256);
            entity.Property(x => x.NormalizedUserName).HasMaxLength(256);
            entity.Property(x => x.Email).HasMaxLength(256);
            entity.Property(x => x.NormalizedEmail).HasMaxLength(256);
            entity.Property(x => x.ConcurrencyStamp).IsConcurrencyToken();
            entity.HasIndex(x => x.NormalizedUserName).IsUnique();
            entity.HasIndex(x => x.NormalizedEmail).IsUnique();
        });
        builder.Entity<UserProfile>(entity =>
        {
            entity.ToTable("panda_user_profiles", table =>
            {
                table.HasCheckConstraint("CK_profile_revision", "\"Revision\" ~ '^[a-f0-9]{32}$'");
                table.HasCheckConstraint("CK_profile_contact_state", "(\"ContactEmailState\" = 0 AND \"ContactEmail\" IS NULL) OR (\"ContactEmailState\" IN (1, 2) AND \"ContactEmail\" IS NOT NULL)");
            });
            entity.HasKey(x => x.UserId);
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            entity.Property(x => x.DisplayName).HasMaxLength(80);
            entity.Property(x => x.Biography).HasMaxLength(1000);
            entity.Property(x => x.ContactEmail).HasMaxLength(256);
            entity.Property(x => x.Revision).HasMaxLength(32).IsConcurrencyToken();
        });
        builder.Entity<ProfileOrganizationVisibility>(entity =>
        {
            entity.ToTable("panda_profile_organization_visibility", table =>
            {
                table.HasCheckConstraint("CK_profile_organization_fields", "\"Fields\" BETWEEN 0 AND 15");
                table.HasCheckConstraint("CK_profile_organization_revision", "\"Revision\" ~ '^[a-f0-9]{32}$'");
                table.HasCheckConstraint("CK_profile_organization_key", "\"OrganizationKey\" <> '00000000-0000-0000-0000-000000000000'::uuid");
            });
            entity.HasKey(x => new { x.UserId, x.OrganizationKey });
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.Property(x => x.Revision).HasMaxLength(32).IsConcurrencyToken();
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<ProfileAvatar>(entity =>
        {
            entity.ToTable("panda_profile_avatars", table =>
            {
                table.HasCheckConstraint("CK_profile_avatar_bytes", "octet_length(\"Bytes\") BETWEEN 1 AND 262144");
                table.HasCheckConstraint("CK_profile_avatar_dimensions", "\"Width\" BETWEEN 1 AND 512 AND \"Height\" BETWEEN 1 AND 512");
            });
            entity.HasKey(x => x.UserId);
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.HasOne<UserProfile>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<ProfileContactChallenge>(entity =>
        {
            entity.ToTable("panda_profile_contact_challenges", table =>
            {
                table.HasCheckConstraint("CK_profile_challenge_digest", "octet_length(\"TokenDigest\") = 32");
                table.HasCheckConstraint("CK_profile_challenge_attempts", "\"FailedAttempts\" BETWEEN 0 AND 5");
                table.HasCheckConstraint("CK_profile_challenge_state", "\"State\" BETWEEN 0 AND 5");
            });
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.Property(x => x.Address).HasMaxLength(256);
            entity.Property(x => x.ExpectedRevision).HasMaxLength(32);
            entity.HasOne<UserProfile>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            entity.HasIndex(x => x.UserId).IsUnique().HasFilter("\"State\" IN (0, 1)");
            entity.HasIndex(x => x.DeliveryId).IsUnique();
            entity.HasIndex(x => x.ExpiresAt);
        });
        builder.Entity<ProfileRateLimit>(entity =>
        {
            entity.ToTable("panda_profile_rate_limits", table =>
            {
                table.HasCheckConstraint("CK_profile_creation_count", "\"CreationCount\" BETWEEN 0 AND 5");
                table.HasCheckConstraint("CK_profile_confirmation_count", "\"ConfirmationCount\" BETWEEN 0 AND 10");
                table.HasCheckConstraint("CK_profile_avatar_count", "\"AvatarCount\" BETWEEN 0 AND 2");
            });
            entity.HasKey(x => x.UserId);
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<PandaRole>(entity =>
        {
            entity.ToTable("panda_roles");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Name).HasMaxLength(256);
            entity.Property(x => x.NormalizedName).HasMaxLength(256);
            entity.Property(x => x.ConcurrencyStamp).IsConcurrencyToken();
            entity.HasIndex(x => x.NormalizedName).IsUnique();
        });
        builder.Entity<PandaUserRole>(entity =>
        {
            entity.ToTable("panda_user_roles");
            entity.HasKey(x => new { x.UserId, x.RoleId });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId);
            entity.HasOne<PandaRole>().WithMany().HasForeignKey(x => x.RoleId);
        });

        builder.Entity<LoginLog>(entity =>
        {
            entity.ToTable("login_logs");
            entity.HasIndex(x => new { x.UserId, x.CreatedAt });
            entity.HasIndex(x => x.UserName);
            // 保留策略（LoginLogRetentionService）按 `CreatedAt < cutoff` 分批删除，谓词不含 UserId，
            // 用不上上面那个以 UserId 打头的复合索引 —— 没有这一条时每日清理会走全表扫描。
            entity.HasIndex(x => x.CreatedAt);
        });

        builder.Entity<AdminAuditLog>(entity =>
        {
            entity.ToTable("admin_audit_logs");
            // 管理台按操作者检索（「这个管理员干了什么」）与按时间线检索两个入口。
            entity.HasIndex(x => new { x.ActorUserId, x.CreatedAt });
            // 保留清理按 CreatedAt 谓词分批删除，同 login_logs 的理由需要单列索引。
            entity.HasIndex(x => x.CreatedAt);
        });

        builder.Entity<AdminNotificationCursor>(entity =>
        {
            entity.ToTable("admin_notification_cursors");
            entity.HasKey(x => x.AdminUserId);
            entity.Property(x => x.AdminUserId).HasMaxLength(450);
        });

        builder.Entity<SessionRevocation>(entity =>
        {
            entity.ToTable("panda_session_revocations");
            entity.HasKey(x => new { x.ClientId, x.SessionIdHash });
            entity.Property(x => x.ClientId).HasMaxLength(128).IsRequired();
            entity.Property(x => x.SessionIdHash).HasMaxLength(64).IsRequired();
            entity.HasIndex(x => x.ExpiresAt);
        });

        builder.Entity<SecurityEvent>(entity =>
        {
            entity.ToTable("panda_security_events");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.EventType).HasMaxLength(128).IsRequired();
            entity.Property(x => x.UserId).HasMaxLength(450);
            entity.Property(x => x.ActorUserId).HasMaxLength(450);
            entity.Property(x => x.TargetType).HasMaxLength(64);
            entity.Property(x => x.TargetId).HasMaxLength(450);
            entity.Property(x => x.AuthenticationMethod).HasMaxLength(64);
            entity.Property(x => x.IpAddress).HasMaxLength(128);
            entity.Property(x => x.UserAgent).HasMaxLength(1024);
            entity.Property(x => x.CorrelationId).HasMaxLength(128);
            entity.HasIndex(x => new { x.UserId, x.CreatedAt });
            entity.HasIndex(x => new { x.EventType, x.CreatedAt });
        });

        builder.Entity<PandaUserClaim>(entity =>
        {
            entity.ToTable("panda_user_claims");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserId).HasMaxLength(450).IsRequired();
            entity.Property(x => x.ClaimType).HasMaxLength(128).IsRequired();
            entity.Property(x => x.ClaimValue).HasMaxLength(2048).IsRequired();
            entity.Property(x => x.Scope).HasMaxLength(128).IsRequired();
            entity.HasIndex(x => new { x.UserId, x.ClaimType, x.ClaimValue, x.Scope }).IsUnique();
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<PandaRoleClaim>(entity =>
        {
            entity.ToTable("panda_role_claims");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.RoleId).HasMaxLength(450).IsRequired();
            entity.Property(x => x.ClaimType).HasMaxLength(128).IsRequired();
            entity.Property(x => x.ClaimValue).HasMaxLength(2048).IsRequired();
            entity.Property(x => x.Scope).HasMaxLength(128).IsRequired();
            entity.HasIndex(x => new { x.RoleId, x.ClaimType, x.ClaimValue, x.Scope }).IsUnique();
            entity.HasOne<PandaRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ExternalIdentity>(entity =>
        {
            entity.ToTable("panda_external_identities");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserId).HasMaxLength(450).IsRequired();
            entity.Property(x => x.Provider).HasMaxLength(64).IsRequired();
            entity.Property(x => x.ProviderSubject).HasMaxLength(450).IsRequired();
            entity.Property(x => x.DisplayName).HasMaxLength(256);
            entity.Property(x => x.EmailSnapshot).HasMaxLength(256);
            entity.HasIndex(x => new { x.Provider, x.ProviderSubject }).IsUnique()
                .HasFilter("\"UnlinkedAt\" IS NULL");
            entity.HasIndex(x => new { x.UserId, x.UnlinkedAt });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<EmailVerification>(entity =>
        {
            entity.ToTable("panda_email_verifications");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Purpose).HasConversion<string>().HasMaxLength(32);
            entity.Property(x => x.SubjectId).HasMaxLength(450);
            entity.Property(x => x.NormalizedTarget).HasMaxLength(256);
            entity.Property(x => x.TokenHash).HasMaxLength(64);
            entity.Property(x => x.ConsumedAt).IsConcurrencyToken();
            entity.Property(x => x.Attempts).IsConcurrencyToken();
            entity.HasIndex(x => x.TokenHash).IsUnique();
            entity.HasIndex(x => x.ExpiresAt);
            entity.HasIndex(x => new { x.SubjectId, x.Purpose, x.NormalizedTarget, x.CreatedAt });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.SubjectId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<PasswordResetRequest>(entity =>
        {
            entity.ToTable("panda_password_reset_requests");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Purpose).HasConversion<string>().HasMaxLength(32);
            entity.Property(x => x.SubjectId).HasMaxLength(450);
            entity.Property(x => x.NormalizedTarget).HasMaxLength(256);
            entity.Property(x => x.TokenHash).HasMaxLength(64);
            entity.Property(x => x.ConsumedAt).IsConcurrencyToken();
            entity.Property(x => x.Attempts).IsConcurrencyToken();
            entity.HasIndex(x => x.TokenHash).IsUnique();
            entity.HasIndex(x => x.ExpiresAt);
            entity.HasIndex(x => new { x.NormalizedTarget, x.Purpose, x.CreatedAt });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.SubjectId).OnDelete(DeleteBehavior.SetNull);
        });

        builder.Entity<SigningKeyRecord>(entity =>
        {
            entity.ToTable("signing_keys");
            entity.HasKey(x => x.KeyId);
        });

        builder.Entity<MfaTotpFactor>(entity =>
        {
            entity.ToTable("panda_totp_factors");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.KeyVersion).HasMaxLength(32);
            entity.Property(x => x.Nonce).IsRequired();
            entity.Property(x => x.Ciphertext).IsRequired();
            entity.Property(x => x.Tag).IsRequired();
            entity.Property(x => x.ConcurrencyStamp).IsConcurrencyToken();
            entity.HasIndex(x => x.UserId, "IX_panda_totp_factors_UserId_Confirmed")
                .IsUnique().HasFilter("\"RevokedAt\" IS NULL AND \"ConfirmedAt\" IS NOT NULL");
            entity.HasIndex(x => x.UserId, "IX_panda_totp_factors_UserId_Pending")
                .IsUnique().HasFilter("\"RevokedAt\" IS NULL AND \"ConfirmedAt\" IS NULL");
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<MfaRecoveryEvent>(entity =>
        {
            entity.ToTable("panda_mfa_recovery_events");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Reason).HasMaxLength(500);
            entity.Property(x => x.AuthenticationMethod).HasMaxLength(32);
            entity.Property(x => x.RequestId).HasMaxLength(128);
            entity.HasIndex(x => new { x.ActorUserId, x.CreatedAt });
            entity.HasIndex(x => new { x.TargetUserId, x.CreatedAt });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.ActorUserId).OnDelete(DeleteBehavior.Restrict);
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.TargetUserId).OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<MfaRecoveryCode>(entity =>
        {
            entity.ToTable("panda_mfa_recovery_codes");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.UserId).HasMaxLength(450).IsRequired();
            entity.Property(x => x.CodeHash).HasMaxLength(128).IsRequired();
            entity.Property(x => x.Salt).HasMaxLength(64).IsRequired();
            entity.HasIndex(x => new { x.UserId, x.ConsumedAt });
            entity.HasOne<PandaUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<MfaChallenge>(entity =>
        {
            entity.ToTable("panda_mfa_challenges");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Purpose).HasMaxLength(64).IsRequired();
            entity.Property(x => x.SubjectId).HasMaxLength(450).IsRequired();
            entity.Property(x => x.Value).IsRequired();
            // 保留清理按 ExpiresAt 谓词分批删除，同 login_logs 的理由需要单列索引。
            entity.HasIndex(x => x.ExpiresAt);
        });
    }
}
