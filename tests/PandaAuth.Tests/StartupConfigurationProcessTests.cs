using System.Diagnostics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Shared;
using Xunit;

namespace PandaAuth.Tests;

public sealed class StartupConfigurationProcessTests
{
    [Fact]
    public async Task ValidRuntimeValidation_DoesNotConnectOrGenerateKeys()
    {
        await using var fixture = new ProcessFixture();
        var result = await fixture.RunAsync(["--validate-config", "--mode", "runtime"]);
        Assert.Equal(0, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.True(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.Empty(Directory.GetFiles(fixture.Root, "*.xml", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData("Auth__ApplicationGrants__Enforce__account-admin", "sentinel-do-not-disclose", "account_cutover_invalid")]
    [InlineData("Auth__ApplicationGrants__Enforce__account-admin__enabled", "true", "account_cutover_invalid")]
    [InlineData("Auth__ApplicationGrants__Enforce__sentinel-do-not-disclose", "true", "account_cutover_invalid")]
    [InlineData("Auth__ApplicationGrants__Enforce__pandamade-admin", "true", "account_cutover_invalid")]
    [InlineData("Auth__ApplicationGrants__Enforce__cloud-console", "true", "account_cutover_invalid")]
    [InlineData("Auth__ApplicationGrants__AdminShell", "true", "account_cutover_invalid")]
    [InlineData("Auth__SessionState__AccountSsoEnabled", "true", "account_cutover_invalid")]
    [InlineData("Auth__SessionState__PublicSso", "Bamboo", "account_cutover_invalid")]
    [InlineData("IdentityWorkspace__GrantActionsOnly", "true", "account_cutover_invalid")]
    [InlineData("IdentityWorkspace__GrantMigrationOnly", "true", "account_cutover_invalid")]
    [InlineData("Auth__DataProtectionKeyPath", "", "dp_required")]
    [InlineData("Auth__CookieSecure", "SameAsRequest", "secure_cookie_required")]
    [InlineData("Auth__CookieSecure", "Never", "auth_binding_invalid")]
    [InlineData("Auth__Issuer", "http://fixture.invalid/", "issuer_https_required")]
    [InlineData("Auth__Issuer", "https://user:sentinel-do-not-disclose@fixture.invalid/", "issuer_invalid")]
    [InlineData("Auth__Mfa__TotpEncryptionKey", "sentinel-do-not-disclose", "mfa_invalid")]
    [InlineData("Auth__Keys__ValidityDays", "91", "signing_window_invalid")]
    [InlineData("Email__ApiKey", "", "email_invalid")]
    [InlineData("PANDA_AUTH_TRUSTED_PROXY", "100.64.0.0/16", "proxy_invalid")]
    public async Task RuntimeValidation_RejectsBeforeDatabaseAccess_WithRedactedErrors(string key, string value, string code)
    {
        await using var fixture = new ProcessFixture();
        fixture.Environment[key] = value;
        var result = await fixture.RunAsync(["--validate-config", "--mode", "runtime"]);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.False(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.Contains(json.RootElement.GetProperty("errors").EnumerateArray(), error => error.GetProperty("code").GetString() == code);
        Assert.DoesNotContain("sentinel-do-not-disclose", result.Output + result.Error);
    }

    [Fact]
    public async Task AccountCutoverValidationSeparatesMigrationFromEnforcedActions()
    {
        await using var fixture = new ProcessFixture();
        var env = fixture.Environment;
        env["Auth__Issuer"] = PandaMadeScopes.CloudIssuer;
        env["Auth__UnifiedAccountAdmission__Enabled"] = "true";
        env["Auth__EmailLogin__AccountAdminEnabled"] = "true";
        env["IdentityWorkspace__GrantMigrationOnly"] = "true";
        env["Auth__ApplicationGrants__Operators"] = "synthetic-operator";
        async Task<int> Validate() => (await fixture.RunAsync(["--validate-config", "--mode", "runtime"])).Code;
        Assert.Equal(0, await Validate());
        env["Auth__ApplicationGrants__Enforce__account-admin"] = "true";
        Assert.Equal(2, await Validate());
        env["Auth__ApplicationGrants__Enforce__identity-admin"] = "true";
        env["Auth__ApplicationGrants__AdminShell"] = "true";
        env["IdentityWorkspace__GrantActionsOnly"] = "true";
        Assert.Equal(2, await Validate());
        env["IdentityWorkspace__GrantMigrationOnly"] = "false";
        env["Auth__SessionState__AccountSsoEnabled"] = "true";
        env["Auth__SessionState__SharedLogoutEnabled"] = "true";
        Assert.Equal(0, await Validate());
        env["Auth__ApplicationGrants__ManagePandaMadeAdmin"] = "true";
        Assert.Equal(2, await Validate());
        env["Auth__EmailLogin__PandaMadeAdminEnabled"] = "true";
        env["Auth__ApplicationGrants__Enforce__pandamade-admin"] = "true";
        Assert.Equal(0, await Validate());
        env["Auth__Issuer"] = PandaMadeScopes.Issuer;
        Assert.Equal(2, await Validate());
    }

    [Fact]
    public async Task ActualStartup_RejectsMissingDp_BeforeConnecting()
    {
        await using var fixture = new ProcessFixture();
        fixture.Environment["Auth__DataProtectionKeyPath"] = "";
        var result = await fixture.RunAsync([]);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Error);
        Assert.Contains(json.RootElement.GetProperty("errors").EnumerateArray(), error => error.GetProperty("code").GetString() == "dp_required");
        Assert.DoesNotContain("Npgsql", result.Error + result.Output);
    }

    [Fact]
    public async Task MigrateValidation_DoesNotRequireRuntimeDpCookieOrEmail()
    {
        await using var fixture = new ProcessFixture();
        fixture.Environment["Auth__DataProtectionKeyPath"] = "";
        fixture.Environment["Auth__CookieSecure"] = "SameAsRequest";
        fixture.Environment["Email__ApiKey"] = "";
        var result = await fixture.RunAsync(["--validate-config", "--mode", "migrate"]);
        Assert.Equal(0, result.Code);
    }

    [Theory]
    [InlineData("--validate-config")]
    [InlineData("--validate-config", "--mode", "other")]
    [InlineData("--validate-config", "--mode", "runtime", "--migrate")]
    [InlineData("--security-state", "--migrate")]
    public async Task InvalidCommandShape_DoesNotFallIntoWebStartup(params string[] arguments)
    {
        await using var fixture = new ProcessFixture();
        var result = await fixture.RunAsync(arguments);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.False(json.RootElement.GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task DevelopmentLoopback_CanValidateWithoutProductionMaterials()
    {
        await using var fixture = new ProcessFixture();
        fixture.Environment["ASPNETCORE_ENVIRONMENT"] = "Development";
        fixture.Environment["DOTNET_ENVIRONMENT"] = "Development";
        fixture.Environment["Auth__Issuer"] = "http://localhost:12999/";
        fixture.Environment["Auth__DataProtectionKeyPath"] = "";
        fixture.Environment["Auth__CookieSecure"] = "SameAsRequest";
        fixture.Environment["Auth__Mfa__TotpEncryptionKey"] = "";
        fixture.Environment["Email__ApiKey"] = "";
        var result = await fixture.RunAsync(["--validate-config", "--mode", "runtime"]);
        Assert.Equal(0, result.Code);
    }

    [PostgresFact]
    public async Task ClientInventory_SeparatesCallbacksAndLiveTokensWithoutExposingPayloads()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync();
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var app = new OpenIddictEntityFrameworkCoreApplication
        {
            ClientId = "synthetic-web", ClientSecret = "private-marker",
            RedirectUris = """["https://auth.pandacloud.cc/public/me/callback?private-marker","https://account.pandacloud.cc/me/callback"]""",
            PostLogoutRedirectUris = """["https://auth.pandacloud.cc/admin/logout","https://auth.pandacloud.cc/administer"]"""
        };
        db.Add(app);
        db.Add(new OpenIddictEntityFrameworkCoreApplication { ClientId = "machine" });
        void Token(string status, int hours, string type = "refresh_token") => db.Add(new OpenIddictEntityFrameworkCoreToken
        {
            Application = app, Status = status, Type = type, Subject = "private-marker",
            ExpirationDate = DateTime.UtcNow.AddHours(hours)
        });
        Token("valid", 1);
        Token("valid", -1);
        Token("revoked", 1);
        Token("valid", 1, OpenIddictConstants.TokenTypeIdentifiers.RefreshToken);
        Token("valid", -1, OpenIddictConstants.TokenTypeIdentifiers.RefreshToken);
        Token("revoked", 1, OpenIddictConstants.TokenTypeIdentifiers.RefreshToken);
        Token("valid", 1, OpenIddictConstants.TokenTypeIdentifiers.Private.AuthorizationCode);
        await db.SaveChangesAsync();

        await using var process = new ProcessFixture();
        process.Environment["PANDA_AUTH_CLIENT_AUDIT_CONNECTION"] = db.Database.GetConnectionString()!;
        const string command = "--audit-account-clients";
        Assert.Equal(1, (await process.RunAsync([command])).Code);
        process.Environment["Auth__Issuer"] = ApplicationGrantAuditCommand.Issuer;
        Assert.Equal(1, (await process.RunAsync([command, "--migrate"])).Code);
        var result = await process.RunAsync([command]);
        Assert.Equal(0, result.Code);
        Assert.DoesNotContain("private-marker", result.Output + result.Error);
        using var json = JsonDocument.Parse(result.Output);
        var clients = json.RootElement.GetProperty("clients");
        Assert.Equal(2, clients.GetArrayLength());
        Assert.Equal(0, clients[0].GetProperty("login").GetArrayLength());
        var web = clients[1];
        Assert.Equal("synthetic-web", web.GetProperty("clientId").GetString());
        Assert.Equal(2, web.GetProperty("refreshTokens").GetInt64());
        Assert.Equal(1, web.GetProperty("authorizationCodes").GetInt64());
        var exact = System.Text.Encoding.UTF8.GetBytes("https://auth.pandacloud.cc/public/me/callback?private-marker");
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(exact)),
            web.GetProperty("login")[0].GetProperty("sha256").GetString());
        Assert.Equal("public-me", web.GetProperty("login")[0].GetProperty("target").GetString());
        Assert.Equal("account", web.GetProperty("login")[1].GetProperty("target").GetString());
        Assert.Equal("admin", web.GetProperty("logout")[0].GetProperty("target").GetString());
        Assert.Equal("other", web.GetProperty("logout")[1].GetProperty("target").GetString());
        app.RedirectUris = "private-marker";
        await db.SaveChangesAsync();
        var invalid = await process.RunAsync([command]);
        Assert.Equal(1, invalid.Code);
        Assert.DoesNotContain("private-marker", invalid.Output + invalid.Error);
        Assert.DoesNotContain("synthetic-web", invalid.Output);
    }

    [PostgresFact]
    public async Task AccountRolloutMigration_PreservesSubjectsAndRevocationsWithoutSeeding()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.GetService<IMigrator>().MigrateAsync("20261210174043_AddEmailActivationPending");
        var existing = new PandaUser { Audience = AccountAudience.Platform, PasswordHash = "unchanged" };
        var ordinary = new PandaUser();
        db.Users.AddRange(existing, ordinary);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        // Before R1 the database still defaults omitted values to platform access.
        Assert.Equal(AccountAudience.Public, (await db.Users.SingleAsync(x => x.Id == ordinary.Id)).Audience);

        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        process.Environment["Auth__Seed__Enabled"] = "false";
        Assert.Equal(0, (await process.RunAsync(["--migrate"])).Code);
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        Assert.Empty(await db.ApplicationGrants.ToListAsync());
        Assert.Empty(await db.AccountBrowserSessions.ToListAsync());
        Assert.Equal(1, await db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE panda_users SET \"Audience\" = DEFAULT WHERE \"Id\" = {ordinary.Id}"));
        var grant = new ApplicationGrant { UserId = existing.Id, ApplicationKey = ApplicationGrant.AccountAdmin };
        grant.Change(true, "operator", DateTimeOffset.UtcNow);
        grant.Change(false, "operator", DateTimeOffset.UtcNow);
        db.ApplicationGrants.Add(grant);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        Assert.Equal(0, (await process.RunAsync(["--migrate"])).Code);
        Assert.Equal(2, await db.Users.CountAsync());
        var preserved = await db.Users.SingleAsync(x => x.Id == existing.Id);
        Assert.Equal(AccountAudience.Platform, preserved.Audience);
        Assert.Equal("unchanged", preserved.PasswordHash);
        Assert.Equal(AccountAudience.Public, (await db.Users.SingleAsync(x => x.Id == ordinary.Id)).Audience);
        var revoked = await db.ApplicationGrants.SingleAsync();
        Assert.False(revoked.Enabled);
        Assert.Equal(2, revoked.Version);
        Assert.Equal("operator", revoked.RevokedBy);
    }

    [PostgresFact]
    public async Task SecurityState_ReportsActualSchema_WithoutSeedingOrCreatingKeys()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        var legacy = await process.RunAsync(["--security-state"]);
        Assert.Equal(0, legacy.Code);
        using var old = JsonDocument.Parse(legacy.Output);
        Assert.Equal("legacy", old.RootElement.GetProperty("compatibility").GetString());
        var migrations = db.Database.GetMigrations().ToArray();
        Assert.Equal(Array.IndexOf(migrations, OperationalCommand.SigningMigration), (await db.Database.GetAppliedMigrationsAsync()).Count());

        await db.Database.MigrateAsync();
        var current = await process.RunAsync(["--security-state"]);
        Assert.Equal(0, current.Code);
        using var upgraded = JsonDocument.Parse(current.Output);
        Assert.Equal("online-signing-v1", upgraded.RootElement.GetProperty("compatibility").GetString());
        Assert.Equal(old.RootElement.GetProperty("databaseFingerprint").GetString(), upgraded.RootElement.GetProperty("databaseFingerprint").GetString());
        Assert.Empty(await db.SigningKeys.ToListAsync());
        Assert.Empty(await db.Users.ToListAsync());
        Assert.Contains(OperationalCommand.SigningMigration, await db.Database.GetAppliedMigrationsAsync());
    }

    [PostgresFact]
    public async Task SecurityState_PartialOrConflictingSchema_IsUnknownRatherThanLegacy()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync();
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM \"__EFMigrationsHistory\" WHERE \"MigrationId\" = {OperationalCommand.SigningMigration}");
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        var result = await process.RunAsync(["--security-state"]);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.False(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.DoesNotContain("Npgsql", result.Error + result.Output);
    }

    [Theory]
    [InlineData("--migrate-admin-resource-only", "--migrate")]
    [InlineData("--migrate-admin-resource-only=1")]
    public async Task ResourceMigration_InvalidShapeFailsClosedBeforeDatabaseAccess(params string[] arguments)
    {
        await using var process = new ProcessFixture();
        var result = await process.RunAsync(arguments);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.False(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.DoesNotContain("Npgsql", result.Error + result.Output);
    }

    [PostgresFact]
    public async Task ResourceMigration_UpgradesLegacySchemaWithoutFullSeedingOrKeyInitialization()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        await manager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AdminWeb, ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = "synthetic-original-secret",
            Permissions = { OpenIddictConstants.Permissions.Endpoints.Authorization, OpenIddictConstants.Permissions.Endpoints.Token,
                OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode, OpenIddictConstants.Permissions.ResponseTypes.Code },
            RedirectUris = { new Uri("https://fixture.invalid/original-callback") },
        });
        var original = await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().SingleAsync();
        await using var historical = HistoricalAccountSchema.Open(db);
        historical.Users.Add(new PandaUser { Id = Guid.NewGuid().ToString(), UserName = "fixture-existing", PasswordHash = "unchanged", SecurityStamp = "unchanged" });
        await historical.SaveChangesAsync();
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        process.Environment["Auth__Seed__Admin__Email"] = "must-not-create@example.invalid";
        process.Environment["Auth__Seed__Admin__Password"] = "synthetic-must-not-seed-password";
        process.Environment["Auth__Seed__AdminWeb__ClientSecret"] = "synthetic-must-not-reconcile-secret";
        var result = await process.RunAsync(["--migrate-admin-resource-only"]);
        Assert.Equal(0, result.Code);
        using var report = JsonDocument.Parse(result.Output);
        Assert.True(report.RootElement.GetProperty("valid").GetBoolean());
        var after = await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().SingleAsync();
        Assert.Equal(original.ClientSecret, after.ClientSecret);
        Assert.Equal(original.RedirectUris, after.RedirectUris);
        Assert.Contains(OpenIddictConstants.Permissions.Prefixes.Scope + PandaAuthAdminApi.Scope, after.Permissions ?? "");
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.SigningKeys.ToListAsync());
        Assert.Empty(Directory.GetFiles(process.Root, "*.xml", SearchOption.AllDirectories));
        Assert.Contains(OperationalCommand.SigningMigration, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(0, (await process.RunAsync(["--migrate-admin-resource-only"])).Code);
        Assert.False(await db.Database.SqlQueryRaw<bool>("SELECT to_regclass('public.panda_user_profiles') IS NOT NULL AS \"Value\"").SingleAsync());
        Assert.DoesNotContain("20261109033223_AddPrivateSelfProfiles", await db.Database.GetAppliedMigrationsAsync());
    }

    [PostgresFact]
    public async Task ResourceMigration_MissingExistingAdminClientRejectsBeforeDdl()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        var result = await process.RunAsync(["--migrate-admin-resource-only"]);
        Assert.Equal(2, result.Code);
        using var json = JsonDocument.Parse(result.Output);
        Assert.False(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.DoesNotContain(OperationalCommand.SigningMigration, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(0, await db.Users.CountAsync());
        Assert.Equal(0, await db.SigningKeys.CountAsync());
        Assert.DoesNotContain("Npgsql", result.Output + result.Error);
    }

    [PostgresFact]
    public async Task ResourceMigration_FailureAfterDdlKeepsUpgradedSchemaButRollsBackResourceWrites()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AdminWeb, ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = "synthetic-original-secret",
        });
        await db.Database.ExecuteSqlRawAsync("""
            CREATE FUNCTION public.panda_r1_resource_failure() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN RAISE EXCEPTION 'synthetic-resource-write-fault'; END $$;
            CREATE TRIGGER panda_r1_resource_failure BEFORE UPDATE ON "OpenIddictApplications"
              FOR EACH ROW EXECUTE FUNCTION public.panda_r1_resource_failure();
            """);
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        var result = await process.RunAsync(["--migrate-admin-resource-only"]);
        Assert.Equal(2, result.Code);
        Assert.Contains(OperationalCommand.SigningMigration, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(0, await db.Set<OpenIddictEntityFrameworkCoreScope>().CountAsync());
        var app = await db.Set<OpenIddictEntityFrameworkCoreApplication>().AsNoTracking().SingleAsync();
        Assert.DoesNotContain(OpenIddictConstants.Permissions.Prefixes.Scope + PandaAuthAdminApi.Scope, app.Permissions ?? "");
        Assert.DoesNotContain("synthetic-resource-write-fault", result.Output + result.Error);
        Assert.Empty(Directory.GetFiles(process.Root, "*.xml", SearchOption.AllDirectories));
    }

    [PostgresFact]
    public async Task ResourceMigration_RejectsUnprotectedLegacyCredentialRemovalBeforeDdl()
    {
        await using var database = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var scope = database.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AdminWeb, ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = "synthetic-original-secret",
        });
        var user = new PandaUser { Id = Guid.NewGuid().ToString(), UserName = "synthetic-legacy-owner" };
        await using var historical = HistoricalAccountSchema.Open(db);
        historical.Users.Add(user);
        await historical.SaveChangesAsync();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO panda_webauthn_credentials
              ("Id","UserId","CredentialId","PublicKeyCose","SignatureCounter","Aaguid","BackupEligible","BackupState","CreatedAt","UpdatedAt")
            VALUES ({Guid.NewGuid()}, {user.Id}, decode('01','hex'), decode('02','hex'), 0,
                    '00000000-0000-0000-0000-000000000000', false, false, now(), now())
            """);
        var before = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        var result = await process.RunAsync(["--migrate-admin-resource-only"]);
        Assert.Equal(2, result.Code);
        Assert.Equal(before, (await db.Database.GetAppliedMigrationsAsync()).ToArray());
        Assert.Equal(1, await db.Database.SqlQueryRaw<int>("SELECT count(*)::int AS \"Value\" FROM panda_webauthn_credentials").SingleAsync());
        Assert.Empty(await db.Set<OpenIddictEntityFrameworkCoreScope>().ToListAsync());
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ResourceMigration_PgDumpRestorePreservesStateAndAdmission(bool populated)
    {
        await using var source = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var restored = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        using var sourceScope = source.Services.CreateScope();
        using var restoredScope = restored.Services.CreateScope();
        var db = sourceScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await MigrateToPreSigningSchemaAsync(db);
        var target = restoredScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await sourceScope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AdminWeb, ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = "synthetic-restored-secret",
        });
        var user = new PandaUser { Id = Guid.NewGuid().ToString(), UserName = "synthetic-restored-owner", SecurityStamp = "synthetic-preserved-stamp" };
        await using var historical = HistoricalAccountSchema.Open(db);
        historical.Users.Add(user);
        await historical.SaveChangesAsync();
        if (populated)
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO panda_webauthn_credentials
                  ("Id","UserId","CredentialId","PublicKeyCose","SignatureCounter","Aaguid","BackupEligible","BackupState","CreatedAt","UpdatedAt")
                VALUES ({Guid.NewGuid()}, {user.Id}, decode('01','hex'), decode('02','hex'), 0,
                        '00000000-0000-0000-0000-000000000000', false, false, now(), now())
                """);
        var expected = await ActivationPreservation.CaptureAsync(db.Database.GetConnectionString()!);
        await using var process = new ProcessFixture();
        var backup = Path.Combine(process.Root, "synthetic.dump");
        await RunPostgresToolAsync("pg_dump", db.Database.GetConnectionString()!, process.Root,
            ["--format=custom", "--no-owner", "--no-acl", "--file", backup]);
        Assert.Empty(await target.Database.SqlQueryRaw<string>("SELECT tablename AS \"Value\" FROM pg_tables WHERE schemaname = 'public'").ToListAsync());
        await RunPostgresToolAsync("pg_restore", target.Database.GetConnectionString()!, process.Root,
            ["--clean", "--if-exists", "--no-owner", "--no-acl", "--exit-on-error", "--dbname", target.Database.GetDbConnection().Database, backup]);
        ActivationPreservation.RequireUnchanged(expected, await ActivationPreservation.CaptureAsync(target.Database.GetConnectionString()!));
        process.Environment["ConnectionStrings__Migration"] = target.Database.GetConnectionString()!;
        var result = await process.RunAsync(["--migrate-admin-resource-only"]);
        Assert.Equal(populated ? 2 : 0, result.Code);
        if (populated)
        {
            ActivationPreservation.RequireUnchanged(expected, await ActivationPreservation.CaptureAsync(target.Database.GetConnectionString()!));
            Assert.Equal(1, await target.Database.SqlQueryRaw<int>("SELECT count(*)::int AS \"Value\" FROM panda_webauthn_credentials").SingleAsync());
        }
        else
        {
            var expectedMigrations = target.Database.GetMigrations()
                .TakeWhile(id => string.CompareOrdinal(id, "20261031111911_AllowTotpRotation") <= 0);
            Assert.Equal(expectedMigrations, await target.Database.GetAppliedMigrationsAsync());
            Assert.False(await target.Database.SqlQueryRaw<bool>("SELECT to_regclass('public.panda_user_profiles') IS NOT NULL AS \"Value\"").SingleAsync());
            await using var historicalTarget = HistoricalAccountSchema.Open(target);
            Assert.Equal("synthetic-preserved-stamp", (await historicalTarget.Users.AsNoTracking().SingleAsync()).SecurityStamp);
            Assert.Equal(0, (await process.RunAsync(["--migrate-admin-resource-only"])).Code);
        }
    }

    [PostgresTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ResourceMigration_UnreviewedOrGappedHistoryRejectsBeforeChanges(bool gap)
    {
        await using var fixture = await AuthQualityPostgresFixture.CreateAsync();
        using var scope = fixture.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = FirstPartyClients.AdminWeb, ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ClientSecret = "synthetic-original-secret",
        });
        if (gap)
            await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM \"__EFMigrationsHistory\" WHERE \"MigrationId\" = {OperationalCommand.SigningMigration}");
        else
            await db.Database.ExecuteSqlRawAsync("INSERT INTO \"__EFMigrationsHistory\" VALUES ('20990101000000_Unreviewed','10.0.12')");
        var before = await ActivationPreservation.CaptureAsync(db.Database.GetConnectionString()!);
        await using var process = new ProcessFixture();
        process.Environment["ConnectionStrings__Migration"] = db.Database.GetConnectionString()!;
        Assert.Equal(2, (await process.RunAsync(["--migrate-admin-resource-only"])).Code);
        ActivationPreservation.RequireUnchanged(before, await ActivationPreservation.CaptureAsync(db.Database.GetConnectionString()!));
    }

    [PostgresFact]
    public async Task ProfileBackupRestore_preserves_avatar_proof_revision_and_rate_counters()
    {
        await using var source = await AuthQualityPostgresFixture.CreateAsync();
        await using var destination = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var sourceScope = source.Services.CreateAsyncScope();
        await using var destinationScope = destination.Services.CreateAsyncScope();
        var db = sourceScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var target = destinationScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var user = new PandaUser { Email = "backup-profile@example.invalid" };
        var revision = new string('c', 32); var challenge = Guid.NewGuid();
        var bytes = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ProfileAvatar", "seed.png"));
        db.Users.Add(user);
        db.UserProfiles.Add(new UserProfile { UserId = user.Id, Revision = revision, DisplayName = "Synthetic profile",
            ContactEmail = "contact@example.invalid", ContactEmailState = ProfileContactEmailState.Pending });
        db.ProfileAvatars.Add(new ProfileAvatar { UserId = user.Id, Bytes = bytes, Width = 64, Height = 32 });
        db.ProfileContactChallenges.Add(new ProfileContactChallenge { Id = challenge, UserId = user.Id,
            Address = "contact@example.invalid", TokenDigest = new byte[32], ExpectedRevision = revision,
            DeliveryId = Guid.NewGuid(), State = ProfileContactChallengeState.Delivered,
            CreatedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10) });
        db.ProfileRateLimits.Add(new ProfileRateLimit { UserId = user.Id, CreationCount = 5, ConfirmationCount = 7, AvatarCount = 2 });
        await db.SaveChangesAsync();
        await using var scratch = new ProcessFixture();
        var dump = Path.Combine(scratch.Root, "profile.dump");
        await RunPostgresToolAsync("pg_dump", db.Database.GetConnectionString()!, scratch.Root,
            ["--format=custom", "--no-owner", "--no-acl", "--file", dump]);
        await RunPostgresToolAsync("pg_restore", target.Database.GetConnectionString()!, scratch.Root,
            ["--no-owner", "--no-acl", "--exit-on-error", "--dbname", target.Database.GetDbConnection().Database, dump]);
        Assert.Equal(revision, (await target.UserProfiles.AsNoTracking().SingleAsync()).Revision);
        Assert.Equal(bytes, (await target.ProfileAvatars.AsNoTracking().SingleAsync()).Bytes);
        var proof = await target.ProfileContactChallenges.AsNoTracking().SingleAsync();
        Assert.Equal(challenge, proof.Id); Assert.Equal(revision, proof.ExpectedRevision);
        Assert.Equal(ProfileContactChallengeState.Delivered, proof.State); Assert.Equal(new byte[32], proof.TokenDigest);
        var rate = await target.ProfileRateLimits.AsNoTracking().SingleAsync();
        Assert.Equal(5, rate.CreationCount); Assert.Equal(7, rate.ConfirmationCount); Assert.Equal(2, rate.AvatarCount);
        Assert.False(target.Database.HasPendingModelChanges());
    }

    [PostgresFact]
    public async Task RestoredDatabaseSeedKeepsTheSameAdministratorAfterChangingEmail()
    {
        await using var source = await SecurityProtocolFixture.CreateAsync();
        await using var destination = await AuthQualityPostgresFixture.CreateAsync(migrate: false);
        await using var original = source.Context();
        using var restoredScope = destination.Services.CreateScope();
        var restored = restoredScope.ServiceProvider.GetRequiredService<PandaAuthDbContext>();
        var account = await original.Users.SingleAsync();
        account.Email = "restored-login@example.test";
        account.NormalizedEmail = account.Email.ToUpperInvariant();
        account.UserName = "compatibility-value";
        account.NormalizedUserName = account.UserName.ToUpperInvariant();
        await original.SaveChangesAsync();
        var roles = await original.UserRoles.Where(row => row.UserId == account.Id).Select(row => row.RoleId).ToListAsync();

        await using var process = new ProcessFixture();
        var archive = Path.Combine(process.Root, "administrator.dump");
        await RunPostgresToolAsync("pg_dump", source.ConnectionString, process.Root,
            ["--format=custom", "--no-owner", "--no-acl", "--file", archive]);
        await RunPostgresToolAsync("pg_restore", restored.Database.GetConnectionString()!, process.Root,
            ["--no-owner", "--no-acl", "--exit-on-error", "--dbname", restored.Database.GetDbConnection().Database, archive]);

        process.Environment["ConnectionStrings__Migration"] = restored.Database.GetConnectionString()!;
        process.Environment["Auth__Seed__Enabled"] = "true";
        process.Environment["Auth__Seed__Me__Enabled"] = "false";
        process.Environment["Auth__Seed__AdminWeb__Enabled"] = "false";
        process.Environment["Auth__Seed__Admin__Email"] = "security-admin@example.test";
        process.Environment["Auth__Seed__Admin__Password"] = "Synthetic!SeedPassword123";
        process.Environment["Auth__Seed__Admin__ExistingAccountId"] = account.Id;

        for (var attempt = 0; attempt < 2; attempt++)
        {
            var result = await process.RunAsync(["--migrate"]);
            Assert.True(result.Code == 0, result.Error);
            var current = await restored.Users.AsNoTracking().SingleAsync();
            Assert.Equal(account.Id, current.Id);
            Assert.Equal(account.Email, current.Email);
            Assert.Equal(account.SecurityStamp, current.SecurityStamp);
            Assert.Equal(account.PasswordHash, current.PasswordHash);
            Assert.Equal(roles, await restored.UserRoles.Where(row => row.UserId == current.Id).Select(row => row.RoleId).ToListAsync());
        }
    }

    private static Task MigrateToPreSigningSchemaAsync(PandaAuthDbContext db)
    {
        var migrations = db.Database.GetMigrations().ToArray();
        return db.GetService<IMigrator>().MigrateAsync(migrations[Array.IndexOf(migrations, OperationalCommand.SigningMigration) - 1]);
    }

    private static async Task RunPostgresToolAsync(string tool, string connection, string root, string[] arguments)
    {
        var endpoint = new Npgsql.NpgsqlConnectionStringBuilder(connection);
        PostgresTestBoundary.ValidateEndpoint(endpoint, PostgresTestBoundary.SharedMode);
        var start = new ProcessStartInfo(tool) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var name in start.Environment.Keys.Where(name => name.StartsWith("PG", StringComparison.OrdinalIgnoreCase)).ToArray()) start.Environment.Remove(name);
        start.Environment["PGHOST"] = endpoint.Host; start.Environment["PGPORT"] = endpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        start.Environment["PGUSER"] = endpoint.Username; start.Environment["PGPASSWORD"] = endpoint.Password ?? "";
        start.Environment["PGDATABASE"] = endpoint.Database; start.Environment["PGSSLMODE"] = "disable";
        start.Environment["PGPASSFILE"] = Path.Combine(root, "unused-passfile");
        start.Environment["PGSERVICEFILE"] = Path.Combine(root, "unused-servicefile");
        start.ArgumentList.Add("--no-password"); foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60)); }
        finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
        await stdout;
        var diagnostic = (await stderr).Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "no diagnostic";
        // Endpoint is validated above and contains only this test's synthetic data.
        Assert.True(process.ExitCode == 0, tool + " failed against the task-owned fixture database: " + diagnostic);
    }

    private sealed class ProcessFixture : IAsyncDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(), "panda-r1-config-" + Guid.NewGuid().ToString("N"));
        internal Dictionary<string, string> Environment { get; } = new()
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Production",
            ["DOTNET_ENVIRONMENT"] = "Production",
            ["ConnectionStrings__Default"] = "Host=127.0.0.1;Port=1;Database=panda_r1_config;Username=fixture;Timeout=1",
            ["ConnectionStrings__Migration"] = "Host=127.0.0.1;Port=1;Database=panda_r1_config;Username=fixture;Timeout=1",
            ["Auth__Issuer"] = "https://fixture.invalid/",
            ["Auth__CookieSecure"] = "Always",
            ["Auth__HttpsRequired"] = "false",
            ["Auth__Mfa__TotpEncryptionKey"] = Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray()),
            ["Email__ApiKey"] = "synthetic-only",
            ["Email__FromAddress"] = "fixture@example.invalid",
            ["PANDA_AUTH_TENANT_NETWORK_MODE"] = "bridge",
            ["PANDA_AUTH_TRUSTED_PROXY"] = "100.64.0.1"
        };

        internal ProcessFixture()
        {
            Directory.CreateDirectory(Root);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Environment["Auth__DataProtectionKeyPath"] = Root;
        }

        internal async Task<(int Code, string Output, string Error)> RunAsync(string[] arguments)
        {
            var start = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = Root, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var name in start.Environment.Keys.Where(name => name.StartsWith("Auth__", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("IdentityWorkspace__", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("Email__", StringComparison.OrdinalIgnoreCase) || name.StartsWith("ConnectionStrings__", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("PANDA_AUTH_", StringComparison.OrdinalIgnoreCase)).ToArray()) start.Environment.Remove(name);
            foreach (var (name, value) in Environment) start.Environment[name] = value;
            foreach (var argument in new[] { "exec", "--runtimeconfig", Path.Combine(AppContext.BaseDirectory, "PandaAuth.Tests.runtimeconfig.json"),
                "--depsfile", Path.Combine(AppContext.BaseDirectory, "PandaAuth.Tests.deps.json"), typeof(AuthOptions).Assembly.Location }.Concat(arguments))
                start.ArgumentList.Add(argument);
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            // Allow a cold CLR/EF start under shared developer-host contention; keep a hard kill deadline.
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60)); }
            finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
            return (process.ExitCode, await output, await error);
        }

        public ValueTask DisposeAsync() { Directory.Delete(Root, recursive: true); return ValueTask.CompletedTask; }
    }
}
