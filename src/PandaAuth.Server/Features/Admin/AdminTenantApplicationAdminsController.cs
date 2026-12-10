using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Configuration;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Server.Infrastructure.Security.Mfa;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Admin;

public interface ITenantApplicationAdminQualification
{
    Task<Guid?> GetQualificationAsync(string instanceKey, string subject, CancellationToken cancellationToken);
}

[ApiController]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme,
    Policy = AdminApiAuthorization.PolicyName)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class AdminTenantApplicationAdminsController(
    IOptions<AuthOptions> options,
    ITenantContextAccessor tenantContext,
    TenantApplicationAdminGrantService grants,
    MfaOperationGrantService mfa,
    SecurityEventWriter audit,
    ITenantApplicationAdminQualification qualification) : Controller
{
    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminApps)]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        if (!TryGetTenant(out _)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();

        return Ok(Applications().ToArray());
    }

    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminAccountsTemplate)]
    public Task<IActionResult> Accounts(string instanceKey, int? page, int? pageSize, CancellationToken ct)
        => ReadAccountsAsync(instanceKey, page, pageSize, legacy: true, ct);

    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminAccountsV2Template)]
    public Task<IActionResult> AccountsV2(string instanceKey, int? page, int? pageSize, CancellationToken ct)
        => ReadAccountsAsync(instanceKey, page, pageSize, legacy: false, ct);

    private async Task<IActionResult> ReadAccountsAsync(string instanceKey, int? page, int? pageSize, bool legacy, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();
        if (!IsRegistered(instanceKey)) return NotFound();

        var number = Math.Max(1, page ?? 1);
        var size = Math.Clamp(pageSize ?? AdminUsersController.DefaultPageSize, 1, AdminUsersController.MaxPageSize);
        return legacy
            ? Ok(await grants.ListAdministratorsAsync(tenant, instanceKey, number, size, ct))
            : Ok(await grants.ListAdministratorsV2Async(tenant, instanceKey, number, size, ct));
    }

    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminOperationsTemplate)]
    public async Task<IActionResult> Operations(string instanceKey, int? page, int? pageSize, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();
        if (!IsRegistered(instanceKey)) return NotFound();

        return Ok(await grants.ListOperationsAsync(tenant, instanceKey, Math.Max(1, page ?? 1),
            Math.Clamp(pageSize ?? AdminUsersController.DefaultPageSize, 1, AdminUsersController.MaxPageSize), ct));
    }

    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminAccountTemplate)]
    public async Task<IActionResult> Get(string instanceKey, string subject, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();
        if (!IsRegistered(instanceKey) || !TenantApplicationAdminOptions.IsSubject(subject) || !await grants.AccountExistsAsync(subject, ct))
            return NotFound();

        return Ok(await grants.ReadAsync(new(tenant, instanceKey, subject), ct));
    }

    [HttpPut(PandaAuthAdminApi.TenantApplicationAdminAccountTemplate)]
    public async Task<IActionResult> Put(
        string instanceKey, string subject, [FromBody] TenantApplicationAdminChange request, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor) return Forbidden();
        if (!IsRegistered(instanceKey) || !TenantApplicationAdminOptions.IsSubject(subject)) return NotFound();

        var settings = options.Value.TenantApplicationAdmin;
        var importRequested = request.ExpectedQualificationId.HasValue;
        var writesEnabled = settings.WritesEnabled != settings.MigrationImportEnabled
            && (importRequested ? settings.MigrationImportEnabled : settings.WritesEnabled);
        IActionResult? proofDenied = null;
        var result = await grants.ChangeAsync(new(tenant, instanceKey, subject), actor, request,
            VerifyProofAsync, cancellationToken => qualification.GetQualificationAsync(instanceKey, subject, cancellationToken),
            ct, writesEnabled);

        return result.Status switch
        {
            TenantApplicationAdminChangeStatus.Applied => Ok(result.State),
            TenantApplicationAdminChangeStatus.Invalid => BadRequest(),
            TenantApplicationAdminChangeStatus.Forbidden => Forbidden(),
            TenantApplicationAdminChangeStatus.Conflict => Conflict(),
            TenantApplicationAdminChangeStatus.QualificationChanged => Conflict(new { code = "qualification_changed" }),
            TenantApplicationAdminChangeStatus.ProofRequired => proofDenied ?? Forbidden(),
            TenantApplicationAdminChangeStatus.NotFound => NotFound(),
            TenantApplicationAdminChangeStatus.Unavailable => StatusCode(StatusCodes.Status503ServiceUnavailable),
            TenantApplicationAdminChangeStatus.Ineligible => UnprocessableEntity(new { code = "account_not_eligible" }),
            _ => throw new InvalidOperationException("Unexpected application administrator change status."),
        };

        async Task<bool> VerifyProofAsync(CancellationToken cancellationToken)
        {
            var parameters = new Dictionary<string, string?>
            {
                ["tenant"] = tenant.Value,
                ["instanceKey"] = instanceKey,
                ["active"] = request.Active == true ? "true" : "false",
                ["expectedRevision"] = request.ExpectedRevision!.Value.ToString(CultureInfo.InvariantCulture),
                ["operationId"] = request.OperationId!.Value.ToString("D"),
            };
            if (request.ExpectedQualificationId is { } expectedQualification)
                parameters["expectedQualificationId"] = expectedQualification.ToString("D");

            proofDenied = await MfaOperationGrantGate.ConsumeAsync(this, mfa, audit, actor,
                MfaOperations.AdminUpdateTenantApplicationAdmin, subject, parameters, cancellationToken);
            return proofDenied is null;
        }
    }

    private string? Actor => User.GetClaim(OpenIddictConstants.Claims.Subject) is { Length: > 0 } subject ? subject : null;

    private bool TryGetTenant(out TenantId tenant)
    {
        tenant = default;
        var auth = options.Value;
        if (!auth.TenantRouting.Enabled
            || DedicatedTenantScope.Resolve(auth, auth.TenantApplicationAdmin.DedicatedTenant) is not { } configured
            || tenantContext.Current is not { } context || context.TenantId != configured
            || !string.Equals(context.CanonicalHost, new Uri(auth.Issuer).Host, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(User.GetClaim(PandaAuthClaims.TenantId), configured.Value, StringComparison.Ordinal)
            || !string.Equals(User.GetClaim(PandaAuthClaims.TenantHost), context.CanonicalHost, StringComparison.OrdinalIgnoreCase))
            return false;

        tenant = configured;
        return true;
    }

    private IEnumerable<TenantApplicationAdminApp> Applications()
    {
        var settings = options.Value.TenantApplicationAdmin;
        return settings.Applications
            .Where(pair => IsInstanceKey(pair.Key) && !string.IsNullOrWhiteSpace(pair.Value))
            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .Select(pair => new TenantApplicationAdminApp(pair.Key, pair.Value)
            {
                WritesEnabled = settings.WritesEnabled && !settings.MigrationImportEnabled,
            });
    }

    private bool IsRegistered(string instanceKey)
        => Applications().Any(app => string.Equals(app.InstanceKey, instanceKey, StringComparison.Ordinal));

    private static bool IsInstanceKey(string value)
        => value is { Length: > 0 and <= 128 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private StatusCodeResult Forbidden() => StatusCode(StatusCodes.Status403Forbidden);
}
