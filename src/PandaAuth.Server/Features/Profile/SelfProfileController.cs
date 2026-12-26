using System.Buffers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;
using PandaAuth.Shared;

namespace PandaAuth.Server.Features.Profile;

[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
[Route("~" + PandaAuthProfileApi.Self)]
public sealed class SelfProfileController(SelfProfileService profiles, SecurityEventWriter audit) : ControllerBase
{
    [HttpGet, Authorize(Policy = ProfileAccess.ReadPolicy)]
    public async Task<IActionResult> Read(CancellationToken ct)
    {
        try { return Profile(await profiles.ReadAsync(ProfileAccess.ActorId(User)!, ct, MayResumeContact())); }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpGet("~" + PandaAuthProfileApi.TimeZone), Authorize(Policy = ProfileAccess.ReadPolicy)]
    public async Task<IActionResult> ReadTimeZone([FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>("Profile:AccountTimeZoneEnabled")) return Error("profile_unavailable", 404);
        try { return Ok(new ProfileTimeZoneDto(await profiles.ReadTimeZoneAsync(ProfileAccess.ActorId(User)!, ct))); }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpPut("~" + PandaAuthProfileApi.TimeZone), Authorize(Policy = ProfileAccess.WritePolicy)]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> WriteTimeZone([FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>("Profile:AccountTimeZoneEnabled")) return Error("profile_unavailable", 404);
        try
        {
            var zone = SelfProfileInput.ParseTimeZone(await ReadJsonAsync(ct));
            await profiles.WriteTimeZoneAsync(ProfileAccess.ActorId(User)!, zone, ct);
            return Ok(new ProfileTimeZoneDto(zone));
        }
        catch (ProfileInputException e) { return Error(e.Code, e.StatusCode); }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpGet("~" + PandaAuthProfileApi.Language), Authorize(Policy = ProfileAccess.ReadPolicy)]
    public async Task<IActionResult> ReadLanguage([FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>("Profile:AccountLanguageEnabled")) return Error("profile_unavailable", 404);
        try { return Ok(new ProfileLanguageDto(await profiles.ReadLanguageAsync(ProfileAccess.ActorId(User)!, ct))); }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpPut("~" + PandaAuthProfileApi.Language), Authorize(Policy = ProfileAccess.WritePolicy)]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> WriteLanguage([FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>("Profile:AccountLanguageEnabled")) return Error("profile_unavailable", 404);
        try
        {
            using var json = JsonDocument.Parse(await ReadJsonAsync(ct),
                new JsonDocumentOptions { MaxDepth = 2, AllowDuplicateProperties = false });
            if (json.RootElement.ValueKind != JsonValueKind.Object)
                return Error("profile_request_invalid", 400);
            var fields = json.RootElement.EnumerateObject();
            if (!fields.MoveNext() || !fields.Current.NameEquals("language") ||
                fields.Current.Value.ValueKind != JsonValueKind.String)
                return Error("profile_request_invalid", 400);
            string? language;
            try { language = fields.Current.Value.GetString(); }
            catch (InvalidOperationException) { return Error("profile_request_invalid", 400); }
            if (fields.MoveNext()) return Error("profile_request_invalid", 400);
            if (language is not ("zh-CN" or "en")) return Error("profile_value_invalid", 422);
            await profiles.WriteLanguageAsync(ProfileAccess.ActorId(User)!, language, ct);
            return Ok(new ProfileLanguageDto(language));
        }
        catch (JsonException) { return Error("profile_request_invalid", 400); }
        catch (ProfileInputException e) { return Error(e.Code, e.StatusCode); }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpPost("~" + PandaAuthProfileApi.HostedSecurity), Authorize(Policy = ProfileAccess.ReadPolicy)]
    [RequestSizeLimit(2048)]
    public IActionResult BeginHostedSecurity([FromBody] HostedSecurityRequest? request,
        [FromServices] HostedSecurityHandoff handoff) =>
        handoff.Issue(User, request?.State) is { } ticket ? Ok(ticket) : Forbid();

    [HttpPost("~" + HostedOperationProofApi.Redeem), Authorize(Policy = ProfileAccess.WritePolicy)]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> RedeemHostedOperation([FromBody] HostedOperationRedemption? input,
        [FromServices] HostedOperationProof proofs, [FromServices] UserService userDirectory,
        [FromServices] IConfiguration config, CancellationToken ct)
    {
        if (!config.GetValue<bool>(HostedOperationProof.EnabledKey)) return Error("profile_unavailable", 404);
        if (input?.Operation is not { } operation || !operation.IsValid() || input.ProofId == Guid.Empty)
            return Error("profile_request_invalid", 400);
        if (User.GetPresenters() is not [var presenter] || presenter != config["Profile:HostedSecurityClientId"] ||
            !User.HasClaim(AccountAdmission.PublicLoginContextClaim, "true") ||
            User.GetClaims(PandaAuthClaims.SsoSessionId) is not [var sid] ||
            await userDirectory.FindByIdAsync(ProfileAccess.ActorId(User)!) is not { } actor)
            return Error("profile_permission_denied", 403);
        var verified = await proofs.RedeemAsync(actor, sid, input, ct);
        return verified is { } at ? Ok(new HostedOperationVerification(at)) : Error("profile_permission_denied", 403);
    }

    [HttpPatch, Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> Patch(CancellationToken ct)
    {
        try
        {
            var revision = RequiredRevision();
            var patch = SelfProfileInput.ParsePatch(await ReadJsonAsync(ct));
            return Profile(await profiles.PatchAsync(ProfileAccess.ActorId(User)!, revision, patch, HttpContext.TraceIdentifier, ct));
        }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    [HttpPost("~" + PandaAuthProfileApi.ContactEmailChallenges), Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> CreateContact([FromServices] ProfileContactService contacts, CancellationToken ct)
    {
        try
        {
            var revision = RequiredRevision();
            var values = await ContactFieldsAsync(["address"], ct);
            var result = await contacts.CreateAsync(ProfileAccess.ActorId(User)!, revision, values["address"], HttpContext.TraceIdentifier, ct, MayResumeContact());
            Response.Headers.ETag = result.Profile.Revision;
            return StatusCode(202, result);
        }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    [HttpPost("~" + PandaAuthProfileApi.ContactEmailConfirmation), Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> ConfirmContact([FromServices] ProfileContactService contacts, CancellationToken ct)
    {
        try
        {
            var values = await ContactFieldsAsync(["challengeId", "token"], ct);
            return Profile(await contacts.ConfirmAsync(ProfileAccess.ActorId(User)!, values["challengeId"], values["token"], HttpContext.TraceIdentifier, ct));
        }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    [HttpDelete("~" + PandaAuthProfileApi.ContactEmail), Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> DeleteContact([FromServices] ProfileContactService contacts, CancellationToken ct)
    {
        try { return Profile(await contacts.DeleteAsync(ProfileAccess.ActorId(User)!, RequiredRevision(), HttpContext.TraceIdentifier, ct)); }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    [HttpGet("~" + PandaAuthProfileApi.Avatar), Authorize(Policy = ProfileAccess.ReadPolicy)]
    public async Task<IActionResult> ReadAvatar([FromServices] ProfileAvatarService avatars, [FromServices] ProfileAvatarDecoder decoder, CancellationToken ct)
    {
        try
        {
            var size = Request.Headers["X-Avatar-Size"];
            if (size.Count > 1 || size.Count == 1 && size[0] is not ("64" or "128"))
                return Error("profile_request_invalid", 400);
            var result = await avatars.ReadAsync(ProfileAccess.ActorId(User)!, ct);
            var bytes = result.Avatar.Bytes;
            if (size.Count == 1)
                bytes = await decoder.DecodeAsync(_ => Task.FromResult(result.Avatar.Bytes), ct, size[0] == "64" ? 64 : 128);
            Response.Headers.ETag = result.Revision;
            Response.Headers["X-Content-Type-Options"] = "nosniff";
            return File(bytes, PandaAuth.Server.Domain.ProfileAvatar.MediaType);
        }
        catch (ProfileOperationException e) { return Error(e.Code, e.StatusCode); }
    }

    [HttpPut("~" + PandaAuthProfileApi.Avatar), Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> PutAvatar([FromServices] ProfileAvatarService avatars, CancellationToken ct)
    {
        try { return Profile(await avatars.PutAsync(ProfileAccess.ActorId(User)!, RequiredRevision(), ReadImageAsync, HttpContext.TraceIdentifier, ct)); }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    [HttpDelete("~" + PandaAuthProfileApi.Avatar), Authorize(Policy = ProfileAccess.WritePolicy)]
    public async Task<IActionResult> DeleteAvatar([FromServices] ProfileAvatarService avatars, CancellationToken ct)
    {
        try { return Profile(await avatars.DeleteAsync(ProfileAccess.ActorId(User)!, RequiredRevision(), HttpContext.TraceIdentifier, ct)); }
        catch (ProfileInputException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
        catch (ProfileOperationException e) { return await RejectedAsync(e.Code, e.StatusCode, ct); }
    }

    private async Task<byte[]> ReadImageAsync(CancellationToken ct)
    {
        const int maximum = 2097152;
        if (!Microsoft.Net.Http.Headers.MediaTypeHeaderValue.TryParse(Request.ContentType, out var media)
            || media.MediaType.Value?.ToLowerInvariant() is not ("image/png" or "image/jpeg" or "image/webp")
            || Request.Headers.ContentEncoding.Any(value => !string.Equals(value, "identity", StringComparison.OrdinalIgnoreCase)))
            throw new ProfileInputException("profile_request_invalid", 415);
        if (Request.ContentLength > maximum) throw new ProfileInputException("profile_request_too_large", 413);
        using var body = new MemoryStream((int)(Request.ContentLength ?? 0));
        var buffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            while (true)
            {
                var count = await Request.Body.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maximum - (int)body.Length + 1)), ct);
                // Exact capacity permits returning the owned buffer without another full payload copy.
                // Actual reads still enforce the limit, including absent or inaccurate Content-Length.
                if (count == 0) return body.Length == body.Capacity ? body.GetBuffer() : body.ToArray();
                if (body.Length + count > maximum) throw new ProfileInputException("profile_request_too_large", 413);
                body.Write(buffer, 0, count);
            }
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    private string RequiredRevision()
    {
        var etags = Request.Headers.IfMatch;
        if (etags.Count == 0) throw new ProfileOperationException("profile_revision_required", 428);
        if (etags.Count != 1 || !SelfProfileInput.IsRevision(etags[0]!))
            throw new ProfileInputException("profile_request_invalid", 400);
        return etags[0]!;
    }

    private async Task<Dictionary<string, string>> ContactFieldsAsync(string[] fields, CancellationToken ct)
    {
        var json = await ReadJsonAsync(ct);
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 4 });
            if (document.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException();
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
                if (!fields.Contains(property.Name, StringComparer.Ordinal) || property.Value.ValueKind != JsonValueKind.String
                    || !result.TryAdd(property.Name, property.Value.GetString()!)) throw new JsonException();
            if (result.Count != fields.Length) throw new JsonException();
            return result;
        }
        catch (JsonException) { throw new ProfileInputException("profile_request_invalid", 400); }
        catch (InvalidOperationException) { throw new ProfileInputException("profile_request_invalid", 400); }
    }

    private Task<string> ReadJsonAsync(CancellationToken ct) => SelfProfileInput.ReadJsonAsync(Request, ct);

    private bool MayResumeContact() =>
        User.GetPresenters() is [FirstPartyClients.MeWeb] && User.HasScope(ProfileScopes.Write);

    private OkObjectResult Profile(SelfProfileDto profile)
    {
        Response.Headers.ETag = profile.Revision;
        return Ok(profile);
    }
    private ObjectResult Error(string code, int status) => StatusCode(status, new ProfileErrorDto(code, HttpContext.TraceIdentifier));
    private async Task<IActionResult> RejectedAsync(string code, int status, CancellationToken ct)
    {
        var actor = ProfileAccess.ActorId(User);
        await audit.RecordAsync(new SecurityEventEntry("profile.mutation.rejected", actor, actor, "profile", null, null,
            new { outcome = code }, null, null, HttpContext.TraceIdentifier), ct);
        return Error(code, status);
    }
}
