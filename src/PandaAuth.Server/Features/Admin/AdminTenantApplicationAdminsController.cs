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
    ITenantApplicationAdminQualification? qualification = null) : Controller
{
    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminApps)]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        if (!TryGetTenant(out _)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();

        return Ok(Applications().ToArray());
    }

    [HttpGet(PandaAuthAdminApi.TenantApplicationAdminAccountTemplate)]
    public async Task<IActionResult> Get(string instanceKey, string subject, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor || !await grants.IsCurrentAdminAsync(actor, ct)) return Forbidden();
        if (!IsRegistered(instanceKey) || !IsSubject(subject) || !await grants.AccountExistsAsync(subject, ct))
            return NotFound();

        return Ok(await grants.ReadAsync(new(tenant, instanceKey, subject), ct));
    }

    [HttpPut(PandaAuthAdminApi.TenantApplicationAdminAccountTemplate)]
    public async Task<IActionResult> Put(
        string instanceKey, string subject, [FromBody] TenantApplicationAdminChange request, CancellationToken ct)
    {
        if (!TryGetTenant(out var tenant)) return NotFound();
        if (Actor is not { } actor) return Forbidden();
        if (!IsRegistered(instanceKey) || !IsSubject(subject)) return NotFound();

        IActionResult? proofDenied = null;
        var result = await grants.ChangeAsync(new(tenant, instanceKey, subject), actor, request,
            VerifyProofAsync, cancellationToken => qualification is null
                ? Task.FromResult<Guid?>(null)
                : qualification.GetQualificationAsync(instanceKey, subject, cancellationToken),
            ct, writesEnabled: options.Value.TenantApplicationAdmin.WritesEnabled);

        return result.Status switch
        {
            TenantApplicationAdminChangeStatus.Applied => Ok(result.State),
            TenantApplicationAdminChangeStatus.Invalid => BadRequest(),
            TenantApplicationAdminChangeStatus.Forbidden => Forbidden(),
            TenantApplicationAdminChangeStatus.Conflict => Conflict(),
            TenantApplicationAdminChangeStatus.ProofRequired => proofDenied ?? Forbidden(),
            TenantApplicationAdminChangeStatus.NotFound => NotFound(),
            TenantApplicationAdminChangeStatus.Unavailable => StatusCode(StatusCodes.Status503ServiceUnavailable),
            TenantApplicationAdminChangeStatus.Ineligible => UnprocessableEntity(new { code = "account_not_eligible" }),
            _ => throw new InvalidOperationException("Unexpected application administrator change status."),
        };

        async Task<bool> VerifyProofAsync(CancellationToken cancellationToken)
        {
            proofDenied = await MfaOperationGrantGate.ConsumeAsync(this, mfa, audit, actor,
                MfaOperations.AdminUpdateTenantApplicationAdmin, subject,
                new Dictionary<string, string?>
                {
                    ["tenant"] = tenant.Value,
                    ["instanceKey"] = instanceKey,
                    ["active"] = request.Active == true ? "true" : "false",
                    ["expectedRevision"] = request.ExpectedRevision!.Value.ToString(CultureInfo.InvariantCulture),
                    ["operationId"] = request.OperationId!.Value.ToString("D"),
                }, cancellationToken);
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
        => options.Value.TenantApplicationAdmin.Applications
            .Where(pair => IsInstanceKey(pair.Key) && !string.IsNullOrWhiteSpace(pair.Value))
            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .Select(pair => new TenantApplicationAdminApp(pair.Key, pair.Value));

    private bool IsRegistered(string instanceKey)
        => Applications().Any(app => string.Equals(app.InstanceKey, instanceKey, StringComparison.Ordinal));

    private static bool IsInstanceKey(string value)
        => value is { Length: > 0 and <= 128 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static bool IsSubject(string value)
        => value is { Length: > 0 and <= 450 } && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);

    private StatusCodeResult Forbidden() => StatusCode(StatusCodes.Status403Forbidden);
}
