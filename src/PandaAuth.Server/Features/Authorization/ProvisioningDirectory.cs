using System.Security.Cryptography;
using System.Text;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Authorization;

internal static class ProvisioningDirectory
{
    internal sealed record Query(string? Email, string? AccountId);

    internal static void Map(WebApplication app)
    {
        var token = app.Configuration["ProvisioningDirectory:AccountToken"];
        var oasis = app.Configuration["ProvisioningDirectory:OasisToken"];
        if (token is null && oasis is null) return;
        if (token is null || oasis is null || token == oasis ||
            oasis.Length < 32 || oasis.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            throw new InvalidOperationException("Separate Account and Oasis directory credentials are required.");
        if (token.Length < 32 || token.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            throw new InvalidOperationException("Invalid provisioning directory credential.");
        var expected = Encoding.UTF8.GetBytes("Bearer " + token);
        var product = Encoding.UTF8.GetBytes("Bearer " + oasis);
        app.MapPost("/internal/v1/provisioning/resolve", async Task<IResult> (
            HttpContext http, Query input, UserService users, AccountAdmission admission,
            ITenantContextAccessor tenant, TimeProvider clock, CancellationToken ct) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!http.Request.IsHttps || tenant.Current is not null ||
                http.Request.Headers.Authorization.Count != 1)
                return Results.Unauthorized();
            var credential = Encoding.UTF8.GetBytes(http.Request.Headers.Authorization.ToString());
            if (!CryptographicOperations.FixedTimeEquals(expected, credential) &&
                !(input.Email is null && CryptographicOperations.FixedTimeEquals(product, credential)))
                return Results.Unauthorized();

            if ((input.Email is null) == (input.AccountId is null) ||
                input.AccountId is { Length: 0 or > 256 } || input.Email is { Length: 0 or > 256 })
                return Results.BadRequest();

            if (await admission.ResolveAsync("oasis-shared-web", ct) != AccountAudience.Public)
                return Results.StatusCode(503);
            var target = input.Email is not null
                ? await users.FindByVerifiedEmailAsync(input.Email.Trim(), ct)
                : await users.FindByIdAsync(input.AccountId!);
            if (!Eligible(target, app.Configuration, clock.GetUtcNow())) return Results.NotFound();
            return Results.Ok(new
            {
                accountId = target!.Id,
                email = target.Email,
                displayName = await users.GetDisplayNameAsync(target.Id, ct)
            });
        });
    }

    internal static bool Eligible(PandaUser? target, IConfiguration config, DateTimeOffset now) =>
        target is { EmailConfirmed: true, EmailActivationPending: false, Status: UserStatus.Active } &&
        !string.IsNullOrWhiteSpace(target.Email) && !string.IsNullOrWhiteSpace(target.Id) &&
        (!target.LockoutEnabled || target.LockoutEnd is null || target.LockoutEnd <= now) &&
        AccountAdmission.Allows(target, AccountAudience.Public, config);
}
