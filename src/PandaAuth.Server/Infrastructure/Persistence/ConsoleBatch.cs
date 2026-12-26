using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using PandaAuth.Shared;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Persistence;

/// <summary>Private write-ahead evidence. A file alone never proves commit.</summary>
internal sealed class ConsoleBatch
{
    internal sealed record State(string Fingerprint, string[] MissingScopes, string[] MissingPermissions);
    internal sealed record Receipt(Guid Attempt, State Before, string After);
    private readonly Guid attempt;
    private readonly string path;
    internal Receipt? Recovery { get; }

    private ConsoleBatch(Guid attempt, string path, Receipt? recovery)
        => (this.attempt, this.path, Recovery) = (attempt, path, recovery);

    internal static ConsoleBatch Open(IConfiguration config, bool recover)
    {
        var id = Guid.ParseExact(config["PANDA_AUTH_CONSOLE_ATTEMPT"]!, "N");
        var root = config["PANDA_AUTH_CONSOLE_JOURNAL"]!;
        if (id == Guid.Empty || !Path.IsPathFullyQualified(root)) throw new InvalidOperationException();
        var path = Path.Combine(root, $"{id:N}.json");
        if (!recover) return new(id, path, null);
        var data = File.ReadAllBytes(path);
        if (!string.Equals(Convert.ToHexStringLower(SHA256.HashData(data)),
                config["PANDA_AUTH_CONSOLE_RECEIPT_SHA256"], StringComparison.Ordinal))
            throw new InvalidOperationException();
        var receipt = JsonSerializer.Deserialize<Receipt>(data)!;
        if (receipt.Attempt != id) throw new InvalidOperationException();
        return new(id, path, receipt);
    }

    internal void Seal(State before, State after)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
            Options = FileOptions.WriteThrough };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var file = new FileStream(path, options);
        JsonSerializer.Serialize(file, new Receipt(attempt, before, after.Fingerprint));
        file.Flush(true);
    }

    // Hash on the database side. Include concurrency stamps for drift detection after apply.
    // For recovery compare the original semantic state, since Update rotates the stamp.
    internal static async Task<State> Capture(PandaAuthDbContext db, string[] missing, string[] absent,
        bool exact = false, bool health = false)
    {
        var fingerprint = await db.Database.SqlQuery<string>($"""
            SELECT encode(sha256(convert_to(jsonb_build_array(current_database(),
              CASE WHEN {exact} THEN to_jsonb(a) ELSE
                (to_jsonb(a) - 'ConcurrencyToken' - 'Permissions') ||
                jsonb_build_object('Permissions', (SELECT jsonb_agg(p ORDER BY p)
                    FROM jsonb_array_elements_text(a."Permissions"::jsonb) AS t(p))) END,
              (SELECT jsonb_agg(to_jsonb(s) ORDER BY s."Name") FROM public."OpenIddictScopes" s
                WHERE s."Name" IN ({CloudControlScopes.ResourcesRead}, {CloudControlScopes.HealthCheck})
                   OR ({health} AND s."Name" IN ({CloudControlScopes.ResourcesManage},
                     {PandaAuthScopes.FleetPlatformOperate}, {PandaAuthScopes.FleetApprove})))
            )::text, 'UTF8')), 'hex') AS "Value"
            FROM public."OpenIddictApplications" a WHERE a."ClientId" = {FirstPartyClients.CloudConsoleWeb}
            """).SingleAsync();
        return new(fingerprint, missing, absent);
    }

    internal async Task RestoreAsync(PandaAuthDbContext db, State current,
        IOpenIddictApplicationManager apps, object client, IOpenIddictScopeManager scopes, IReadOnlyList<string> allowed,
        bool health = false)
    {
        var receipt = Recovery!;
        var prior = receipt.Before;
        if (current.MissingScopes.Length != 0 || current.MissingPermissions.Length != 0
            || current.Fingerprint != receipt.After
            || prior.MissingScopes.Concat(prior.MissingPermissions).Except(allowed).Any())
            throw new InvalidOperationException();

        if (prior.MissingPermissions.Length != 0)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, client);
            foreach (var name in prior.MissingPermissions)
                if (!descriptor.Permissions.Remove(Permissions.Prefixes.Scope + name)) throw new InvalidOperationException();
            await apps.PopulateAsync(client, descriptor);
            await apps.UpdateAsync(client);
        }
        foreach (var name in prior.MissingScopes)
            await scopes.DeleteAsync(await scopes.FindByNameAsync(name) ?? throw new InvalidOperationException());
        if ((await Capture(db, [], [], health: health)).Fingerprint != prior.Fingerprint)
            throw new InvalidOperationException();
    }
}
