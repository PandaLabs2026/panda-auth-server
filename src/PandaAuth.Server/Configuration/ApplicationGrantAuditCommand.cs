using PandaAuth.Server.Infrastructure.Security;
using System.Text.Json;
using Npgsql;
using PandaAuth.Server.Domain;
using PandaAuth.Shared;

namespace PandaAuth.Server.Configuration;

internal static class ApplicationGrantAuditCommand
{
    internal const string Name = "--audit-application-grants";
    internal const string InspectSingle = "--inspect-single-admin-grants";
    internal const string Verify = "--verify-application-grants";
    internal const string Issuer = "https://auth.pandacloud.cc/";
    internal sealed record Subject(string Id, bool Eligible, bool Platform, bool Admin,
        long? BusinessVersion, bool BusinessEnabled, long? IdentityVersion, bool IdentityEnabled);
    internal sealed record Difference(string Subject, string Application, string[] Permissions,
        bool LegacyAccess, bool GrantEnabled, long Version, string Decision);

    private static bool Eligible(NpgsqlDataReader reader) => reader.GetBoolean(1) &&
        AccountEmailLogin.ValidAddress(reader["Email"] as string, reader["NormalizedEmail"] as string);

    internal static Dictionary<string, string[]> Operators(string input)
    {
        using var document = JsonDocument.Parse(input);
        var root = document.RootElement;
        if (root.EnumerateObject().Count() != 2 || root.GetProperty("issuer").GetString() != Issuer)
            throw new InvalidDataException();
        var result = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var entry in root.GetProperty("operators").EnumerateObject())
        {
            var permissions = entry.Value.GetString()?.Split(',', StringSplitOptions.TrimEntries |
                StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            if (entry.Name.Length is 0 or > 255 || entry.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_')
                || permissions is not { Length: > 0 } || permissions.Any(p => p is not ("read" or "edit" or "publish" or "provision"))
                || !result.TryAdd(entry.Name, permissions)) throw new InvalidDataException();
        }
        return result;
    }

    internal static List<Difference> Compare(IEnumerable<Subject> users, Dictionary<string, string[]> operators)
    {
        var rows = new List<Difference>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var user in users)
        {
            seen.Add(user.Id);
            Add(ApplicationGrant.AccountAdmin, operators.GetValueOrDefault(user.Id) ?? [], user.BusinessVersion, user.BusinessEnabled);
            Add(ApplicationGrant.IdentityAdmin, user.Admin ? [PandaAuthRoles.Admin] : [], user.IdentityVersion, user.IdentityEnabled);

            void Add(string key, string[] permissions, long? version, bool enabled)
            {
                if (permissions.Length == 0 && version is null) return;
                var legacy = user.Eligible && user.Platform && permissions.Length != 0;
                var decision = (legacy, enabled) switch
                {
                    (true, true) => "matched",
                    (true, false) when version is null => "candidate",
                    (true, false) => "review-revocation",
                    (false, true) => "unexpected-grant",
                    _ when permissions.Length != 0 => "review-ineligible",
                    _ => "revoked"
                };
                rows.Add(new(user.Id, key, permissions, legacy, enabled, version ?? 0, decision));
            }
        }
        foreach (var (id, permissions) in operators.Where(pair => !seen.Contains(pair.Key)))
            rows.Add(new(id, ApplicationGrant.AccountAdmin, permissions, false, false, 0, "unknown-subject"));
        return rows.OrderBy(r => r.Subject, StringComparer.Ordinal).ThenBy(r => r.Application, StringComparer.Ordinal).ToList();
    }

    // A clean current snapshot alone cannot detect simultaneous loss of both access sources.
    // Diagnostic only. Never emit an enforcement-ready verification report from caller-supplied scope.
    internal static bool SingleAdminMatches(JsonElement request, int accounts, List<Difference> current)
    {
        var baseline = request.GetProperty("baseline");
        var owner = request.GetProperty("owner").GetString();
        var excluded = request.GetProperty("excluded").GetString();
        var applied = request.GetProperty("phase").GetString() switch
        {
            "before" => false,
            "after" or "receipt" => true,
            _ => throw new InvalidDataException()
        };
        return SingleAdminMatches(baseline, owner, excluded, applied, accounts, current);
    }

    internal static bool SingleAdminMatches(JsonElement baseline, string? owner, string? excluded,
        bool applied, int accounts, List<Difference> current)
    {
        if (string.IsNullOrWhiteSpace(owner) || string.IsNullOrWhiteSpace(excluded) || owner == excluded ||
            accounts < 2 || baseline.EnumerateObject().Count() != 4 ||
            baseline.GetProperty("issuer").GetString() != Issuer ||
            baseline.GetProperty("accounts").GetInt32() != accounts || baseline.GetProperty("review").GetInt32() != 3 ||
            current.Count != 3) return false;

        var expected = new HashSet<(string, string)>
        {
            (owner, ApplicationGrant.AccountAdmin), (owner, ApplicationGrant.IdentityAdmin),
            (excluded, ApplicationGrant.IdentityAdmin)
        };
        var before = baseline.GetProperty("differences").Deserialize<List<Difference>>(
            new JsonSerializerOptions { RespectRequiredConstructorParameters = true, UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow });
        if (before is not { Count: 3 }) return false;
        foreach (var row in before)
        {
            if (row is not { Decision: "candidate", LegacyAccess: true, GrantEnabled: false, Version: 0,
                    Permissions.Length: > 0 } || !expected.Remove((row.Subject, row.Application))) return false;
            var live = current.Find(d => d.Subject == row.Subject && d.Application == row.Application);
            var granted = applied && row.Subject == owner;
            if (live is null || !live.LegacyAccess || !row.Permissions.SequenceEqual(live.Permissions) ||
                live.GrantEnabled != granted || live.Version != (granted ? 1 : 0) ||
                live.Decision != (granted ? "matched" : "candidate")) return false;
        }
        return true;
    }

    internal static bool Reconciled(JsonElement baseline, int accounts, List<Difference> current)
    {
        if (baseline.GetProperty("issuer").GetString() != Issuer || accounts <= 0 ||
            baseline.GetProperty("accounts").GetInt32() != accounts) return false;
        var before = baseline.GetProperty("differences").Deserialize<List<Difference>>() ?? throw new InvalidDataException();
        if (before.Count != current.Count ||
            baseline.GetProperty("review").GetInt32() != before.Count(row => row?.Decision == "candidate")) return false;
        var remaining = current.ToDictionary(row => (row.Subject, row.Application));
        foreach (var row in before)
        {
            if (row is null || row.Permissions is null ||
                !remaining.Remove((row.Subject, row.Application), out var after) ||
                !row.Permissions.SequenceEqual(after.Permissions) || row.LegacyAccess != after.LegacyAccess)
                return false;
            if (row.Decision == "candidate")
            {
                if (row.Version != 0 || row.GrantEnabled || !row.LegacyAccess ||
                    after.Decision != "matched" || after.Version != 1 || !after.GrantEnabled) return false;
            }
            else if (row.Decision is not ("matched" or "revoked") || row.Version <= 0 ||
                row.Decision != after.Decision || row.Version != after.Version || row.GrantEnabled != after.GrantEnabled)
                return false;
        }
        return true;
    }

    // Only issuer-bound, enabled StaffGrants are exported by PandaMade. A StaffGrant
    // remains necessary at the API even after admission is enforced independently.
    private static async Task<int> PandaMadeAsync(NpgsqlConnection connection, NpgsqlTransaction tx,
        JsonElement snapshot, JsonElement? baseline, TextWriter output)
    {
        const string application = ApplicationGrant.PandaMadeAdmin;
        if (snapshot.EnumerateObject().Count() != 3 || snapshot.GetProperty("issuer").GetString() != Issuer)
            throw new InvalidDataException();
        var staff = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var entry in snapshot.GetProperty("staff").EnumerateObject())
        {
            var version = entry.Value.GetInt64();
            if (version <= 0 || entry.Name.Length is 0 or > 200 ||
                entry.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_') ||
                !staff.TryAdd(entry.Name, version)) throw new InvalidDataException();
        }
        var staffCount = staff.Count;
        await using var query = new NpgsqlCommand("""
            SELECT u."Id", u."Status" = $1 AND u."EmailConfirmed" AND NOT u."EmailActivationPending"
                AND u."Audience" = $2,
                g."Version", COALESCE(g."Enabled", false),
                u."Email", u."NormalizedEmail"
            FROM panda_users u
            LEFT JOIN panda_application_grants g ON g."UserId" = u."Id" AND g."ApplicationKey" = $3
            """, connection, tx);
        query.Parameters.AddWithValue((int)UserStatus.Active);
        query.Parameters.AddWithValue((int)AccountAudience.Platform);
        query.Parameters.AddWithValue(application);
        await using var reader = await query.ExecuteReaderAsync();
        var differences = new List<Difference>();
        var accounts = 0;
        static string[] Permissions(long version) => version == 0 ? [] :
            [FormattableString.Invariant($"staff:{version}")];
        while (await reader.ReadAsync())
        {
            accounts++;
            var id = reader.GetString(0);
            var assigned = staff.Remove(id, out var staffVersion);
            var existing = !reader.IsDBNull(2);
            if (!assigned && !existing) continue;
            var legacy = assigned && Eligible(reader);
            var enabled = reader.GetBoolean(3);
            var decision = (legacy, enabled) switch
            {
                (true, true) => "matched",
                (true, false) when existing => "review-revocation",
                (true, false) => "candidate",
                (false, true) => "unexpected-grant",
                _ when assigned => "review-ineligible",
                _ => "revoked"
            };
            differences.Add(new(id, application, Permissions(staffVersion), legacy, enabled,
                existing ? reader.GetInt64(2) : 0, decision));
        }
        foreach (var (id, version) in staff)
            differences.Add(new(id, application, Permissions(version), false, false, 0, "unknown-subject"));
        differences.Sort((a, b) => string.CompareOrdinal(a.Subject, b.Subject));
        var review = differences.Count(row => row.Decision is not ("matched" or "revoked"));
        var reconciled = baseline is { } before && before.GetProperty("application").GetString() == application &&
            before.GetProperty("staffCount").GetInt32() == staffCount && Reconciled(before, accounts, differences);
        await output.WriteLineAsync(JsonSerializer.Serialize(new { issuer = Issuer, application, staffCount,
            accounts, review, differences, reconciled }));
        return staffCount > 0 && accounts > 0 && review == 0 && (baseline is null || reconciled) ? 0 : 2;
    }

    // Console entry was available to every eligible platform user. Roles govern
    // the operations inside the application, never eligibility for the launcher.
    private static async Task<int> ConsoleAsync(NpgsqlConnection connection, NpgsqlTransaction tx,
        JsonElement snapshot, JsonElement? baseline, TextWriter output)
    {
        if (snapshot.EnumerateObject().Count() != 3 || snapshot.GetProperty("issuer").GetString() != Issuer ||
            snapshot.GetProperty("application").GetString() != ApplicationGrant.CloudConsole)
            throw new InvalidDataException();
        var roles = snapshot.GetProperty("requiredRoles").Deserialize<string[]>() ?? throw new InvalidDataException();
        if (roles.Length is 0 or > 64 || roles.Any(r => string.IsNullOrWhiteSpace(r) || r.Length > 120 ||
            r.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) || roles.Distinct(StringComparer.Ordinal).Count() != roles.Length)
            throw new InvalidDataException();
        Array.Sort(roles, StringComparer.Ordinal);
        await using var query = new NpgsqlCommand("""
            SELECT u."Id", u."Status" = $1 AND u."EmailConfirmed" AND NOT u."EmailActivationPending", u."Audience" = $2,
                g."Version", COALESCE(g."Enabled", false),
                ARRAY(SELECT r."Name" FROM panda_user_roles ur JOIN panda_roles r ON r."Id" = ur."RoleId"
                      WHERE ur."UserId" = u."Id" AND r."Name" = ANY($4)),
                u."Email", u."NormalizedEmail"
            FROM panda_users u
            LEFT JOIN panda_application_grants g ON g."UserId" = u."Id" AND g."ApplicationKey" = $3
            ORDER BY u."Id"
            """, connection, tx);
        query.Parameters.AddWithValue((int)UserStatus.Active);
        query.Parameters.AddWithValue((int)AccountAudience.Platform);
        query.Parameters.AddWithValue(ApplicationGrant.CloudConsole);
        query.Parameters.AddWithValue(roles);
        await using var reader = await query.ExecuteReaderAsync();
        var differences = new List<Difference>();
        var accounts = 0;
        while (await reader.ReadAsync())
        {
            accounts++;
            var platform = reader.GetBoolean(2);
            var existing = !reader.IsDBNull(3);
            if (!platform && !existing) continue;
            var eligible = Eligible(reader) && platform;
            var enabled = reader.GetBoolean(4);
            var permissions = reader.GetFieldValue<string[]>(5).Order(StringComparer.Ordinal).ToArray();
            var decision = (eligible, enabled) switch
            {
                (true, false) when existing => "review-revocation",
                (true, _) when permissions.Any(r => r != "cloud-admin") => "review-role-loss",
                (true, true) => "matched",
                (true, false) => "candidate",
                (false, true) => "unexpected-grant",
                _ when !existing => "review-ineligible",
                _ => "revoked"
            };
            differences.Add(new(reader.GetString(0), ApplicationGrant.CloudConsole, permissions,
                eligible, enabled, existing ? reader.GetInt64(3) : 0, decision));
        }
        var review = differences.Count(row => row.Decision is not ("matched" or "revoked"));
        var reconciled = baseline is { } before &&
            before.GetProperty("application").GetString() == ApplicationGrant.CloudConsole &&
            roles.SequenceEqual(before.GetProperty("requiredRoles").Deserialize<string[]>() ?? []) &&
            Reconciled(before, accounts, differences);
        await output.WriteLineAsync(JsonSerializer.Serialize(new { issuer = Issuer, application = ApplicationGrant.CloudConsole,
            requiredRoles = roles, accounts, review, differences, reconciled }));
        return accounts > 0 && review == 0 && (baseline is null || reconciled) ? 0 : 2;
    }

    internal static async Task<List<Subject>> ReadSubjectsAsync(NpgsqlConnection connection,
        NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("""
            SELECT u."Id", u."Status" = $1 AND u."EmailConfirmed" AND NOT u."EmailActivationPending", u."Audience" = $2,
                EXISTS (SELECT 1 FROM panda_user_roles ur JOIN panda_roles r ON r."Id" = ur."RoleId"
                        WHERE ur."UserId" = u."Id" AND r."NormalizedName" = $3),
                b."Version", COALESCE(b."Enabled", false), i."Version", COALESCE(i."Enabled", false),
                u."Email", u."NormalizedEmail"
            FROM panda_users u
            LEFT JOIN panda_application_grants b ON b."UserId" = u."Id" AND b."ApplicationKey" = $4
            LEFT JOIN panda_application_grants i ON i."UserId" = u."Id" AND i."ApplicationKey" = $5
            """, connection, tx);
        query.Parameters.AddWithValue((int)UserStatus.Active);
        query.Parameters.AddWithValue((int)AccountAudience.Platform);
        query.Parameters.AddWithValue(PandaAuthRoles.Admin.ToUpperInvariant());
        query.Parameters.AddWithValue(ApplicationGrant.AccountAdmin);
        query.Parameters.AddWithValue(ApplicationGrant.IdentityAdmin);
        await using var reader = await query.ExecuteReaderAsync(ct);
        var users = new List<Subject>();
        while (await reader.ReadAsync(ct))
            users.Add(new(reader.GetString(0), Eligible(reader), reader.GetBoolean(2), reader.GetBoolean(3),
                reader.IsDBNull(4) ? null : reader.GetInt64(4), reader.GetBoolean(5),
                reader.IsDBNull(6) ? null : reader.GetInt64(6), reader.GetBoolean(7)));
        return users;
    }

    // Diagnostic only. A matching live snapshot alone cannot attribute a change to a request.
    private static async Task<bool> ReceiptMatchesAsync(NpgsqlConnection connection, NpgsqlTransaction tx,
        JsonElement input, Dictionary<string, string[]> operators)
    {
        var owner = input.GetProperty("owner").GetString()!;
        var requestId = input.GetProperty("requestId").GetString();
        var digest = input.GetProperty("requestSha256").GetString();
        if (operators.Count != 1 || operators.GetValueOrDefault(owner) is not ["read"] ||
            requestId is not { Length: 32 } || !requestId.All(char.IsAsciiHexDigitLower) ||
            digest is not { Length: 64 } || !digest.All(char.IsAsciiHexDigitLower))
            throw new InvalidDataException();

        await using var query = new NpgsqlCommand("""
            SELECT e."EventType", e."TargetType", e."TargetId", e."Metadata",
                   e."UserId" = $2 AND e."ActorUserId" = $2 AS owned,
                   g."Enabled" AND g."Version" = 1 AND g."GrantedBy" = $2 AS granted
            FROM panda_security_events e
            LEFT JOIN panda_application_grants g ON g."UserId" = $2 AND g."ApplicationKey" = e."TargetId"
            WHERE e."CorrelationId" = $1 LIMIT 4
            """, connection, tx);
        query.Parameters.AddWithValue(requestId);
        query.Parameters.AddWithValue(owner);
        await using var reader = await query.ExecuteReaderAsync();
        string[] expected = [ApplicationGrant.AccountAdmin, ApplicationGrant.IdentityAdmin];
        var remaining = expected.ToHashSet(StringComparer.Ordinal);
        Guid? action = null;
        var completed = false;
        while (await reader.ReadAsync())
        {
            if (reader.IsDBNull(1) || reader.IsDBNull(2) || reader.IsDBNull(3) ||
                reader.IsDBNull(4) || !reader.GetBoolean(4)) return false;
            using var doc = JsonDocument.Parse(reader.GetString(3), new JsonDocumentOptions { AllowDuplicateProperties = false });
            var data = doc.RootElement;
            var id = data.GetProperty("hostedActionId").GetGuid();
            if (id == Guid.Empty || (action.HasValue && action != id) ||
                data.GetProperty("RequestSha256").GetString() != digest) return false;
            action = id;
            if (reader.GetString(0) == "application.migration.completed")
            {
                if (completed || reader.GetString(1) != "migration" || reader.GetString(2) != requestId ||
                    !data.GetProperty("applications").EnumerateArray().Select(a => a.GetString()).SequenceEqual(expected))
                    return false;
                completed = true;
            }
            else if (reader.GetString(0) != "application.granted" || reader.GetString(1) != "application" ||
                !remaining.Remove(reader.GetString(2)) || reader.IsDBNull(5) || !reader.GetBoolean(5) ||
                data.GetProperty("Version").GetInt64() != 1 || !data.GetProperty("Enabled").GetBoolean()) return false;
        }
        return completed && remaining.Count == 0;
    }

    internal static async Task<int> RunAsync(string? connectionString, TextReader input, TextWriter output,
        bool verify = false, bool inspectSingle = false)
    {
        if (string.IsNullOrWhiteSpace(connectionString)) return 1;
        try
        {
            using var document = JsonDocument.Parse(await input.ReadToEndAsync(), new JsonDocumentOptions { AllowDuplicateProperties = false });
            var root = document.RootElement;
            if (inspectSingle && verify) throw new InvalidDataException();
            var receipt = inspectSingle && root.GetProperty("phase").GetString() == "receipt";
            if ((verify || inspectSingle) && root.EnumerateObject().Count() != (receipt ? 7 : inspectSingle ? 5 : 2))
                throw new InvalidDataException();
            var snapshot = verify || inspectSingle ? root.GetProperty("current") : root;
            var product = snapshot.TryGetProperty("application", out var application);
            if (inspectSingle && product) throw new InvalidDataException();
            if (verify && root.GetProperty("baseline").TryGetProperty("application", out _) != product)
                throw new InvalidDataException();
            var operators = product ? null : Operators(snapshot.GetRawText());
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync();
            await using var tx = await connection.BeginTransactionAsync(
                receipt ? System.Data.IsolationLevel.RepeatableRead : System.Data.IsolationLevel.Unspecified);
            await using var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, tx);
            await readOnly.ExecuteNonQueryAsync();
            if (product && application.GetString() == ApplicationGrant.PandaMadeAdmin)
                return await PandaMadeAsync(connection, tx, snapshot, verify ? root.GetProperty("baseline") : null, output);
            if (product)
                return await ConsoleAsync(connection, tx, snapshot, verify ? root.GetProperty("baseline") : null, output);
            var users = await ReadSubjectsAsync(connection, tx, CancellationToken.None);
            var differences = Compare(users, operators!);
            if (inspectSingle)
            {
                var scopeMatches = SingleAdminMatches(root, users.Count, differences);
                if (receipt)
                {
                    var receiptMatches = scopeMatches && await ReceiptMatchesAsync(connection, tx, root, operators!);
                    await output.WriteLineAsync(JsonSerializer.Serialize(new { receiptMatches }));
                    return receiptMatches ? 0 : 2;
                }
                await output.WriteLineAsync(JsonSerializer.Serialize(new { scopeMatches, accounts = users.Count }));
                return scopeMatches ? 0 : 2;
            }
            var review = differences.Count(row => row.Decision is not ("matched" or "revoked"));
            if (verify)
            {
                var reconciled = Reconciled(root.GetProperty("baseline"), users.Count, differences);
                await output.WriteLineAsync(JsonSerializer.Serialize(new { reconciled, accounts = users.Count, review, differences }));
                return reconciled && review == 0 ? 0 : 2;
            }
            await output.WriteLineAsync(JsonSerializer.Serialize(new { issuer = Issuer, accounts = users.Count, review, differences }));
            return review == 0 && users.Count > 0 ? 0 : 2;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or FormatException or KeyNotFoundException or NpgsqlException or ArgumentException or TimeoutException)
        {
            await output.WriteLineAsync("application-grant-audit-failed");
            return 1;
        }
    }
}
