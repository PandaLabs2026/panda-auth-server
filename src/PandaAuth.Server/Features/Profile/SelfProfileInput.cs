using System.Buffers;
using System.Globalization;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PandaAuth.Server.Features.Profile;

public sealed class ProfileInputException(string code, int statusCode) : Exception(code)
{
    public string Code { get; } = code;
    public int StatusCode { get; } = statusCode;
}

public sealed record ProfileTextPatch(bool HasDisplayName, string? DisplayName, bool HasBiography, string? Biography);

/// <summary>Validation at the profile API input boundary; no account lookup or credential normalization.</summary>
public static partial class SelfProfileInput
{
    public const int MaxJsonBytes = 16 * 1024;

    internal static string? ParseTimeZone(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 2, AllowDuplicateProperties = false });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.GetPropertyCount() != 1 ||
                !root.TryGetProperty("timeZone", out var value)) throw InvalidRequest();
            if (value.ValueKind == JsonValueKind.Null) return null;
            if (value.ValueKind != JsonValueKind.String) throw InvalidRequest();
            var zone = value.GetString()!;
            if (zone == "UTC") return zone;
            if (zone.Length > 128 || !RegionId().IsMatch(zone) ||
                !TimeZoneInfo.TryFindSystemTimeZoneById(zone, out var info) || !info.HasIanaId)
                throw InvalidValue();
            return zone;
        }
        catch (JsonException) { throw InvalidRequest(); }
        catch (InvalidOperationException) { throw InvalidRequest(); }
    }

    [GeneratedRegex(@"\A[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+\z", RegexOptions.CultureInvariant)]
    private static partial Regex RegionId();

    public static ProfileTextPatch ParsePatch(string json)
    {
        if (Encoding.UTF8.GetByteCount(json) > MaxJsonBytes)
            throw new ProfileInputException("profile_request_too_large", 413);
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 4 });
            if (document.RootElement.ValueKind != JsonValueKind.Object) throw InvalidRequest();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            string? displayName = null, biography = null;
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!seen.Add(property.Name)) throw InvalidRequest();
                switch (property.Name)
                {
                    case "displayName":
                        if (property.Value.ValueKind != JsonValueKind.String) throw InvalidRequest();
                        displayName = property.Value.GetString()!.Trim();
                        ValidateScalars(displayName, 1, MaxJsonBytes);
                        break;
                    case "biography":
                        if (property.Value.ValueKind == JsonValueKind.Null) break;
                        if (property.Value.ValueKind != JsonValueKind.String) throw InvalidRequest();
                        biography = property.Value.GetString();
                        ValidateScalars(biography!, 0, 1000);
                        break;
                    default: throw InvalidRequest();
                }
            }
            if (seen.Count == 0) throw InvalidRequest();
            return new(seen.Contains("displayName"), displayName, seen.Contains("biography"), biography);
        }
        catch (JsonException) { throw InvalidRequest(); }
        catch (InvalidOperationException) { throw InvalidRequest(); }
    }

    internal static string NormalizeDisplayName(string value)
    {
        var normalized = value.Trim();
        ValidateScalars(normalized, 1, 80);
        return normalized;
    }

    internal static string NormalizePublicDisplayName(string value)
    {
        const string code = "profile_display_name_invalid";
        var name = value.Trim();
        var remaining = name.AsSpan();
        var visible = false;
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var rune, out var consumed) != OperationStatus.Done)
                throw new ProfileInputException(code, 422);

            var category = Rune.GetUnicodeCategory(rune);
            // Join controls support legitimate scripts and emoji sequences.
            if (category is UnicodeCategory.Control or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                || category == UnicodeCategory.Format && rune.Value is not (0x200C or 0x200D)
                || rune.Value is 0x034F or 0x115F or 0x1160 or 0x2800 or 0x3164 or 0xFFA0)
                throw new ProfileInputException(code, 422);

            visible |= category is not (UnicodeCategory.Format or UnicodeCategory.SpaceSeparator
                or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark);
            remaining = remaining[consumed..];
        }

        if (!visible || new StringInfo(name).LengthInTextElements > 40)
            throw new ProfileInputException(code, 422);
        return name;
    }

    public static string NormalizeContactAddress(string address)
    {
        if (address.Any(char.IsControl)) throw InvalidValue();
        address = address.Trim();
        if (address.Length is < 1 or > 256 || !MailAddress.TryCreate(address, out var parsed)
            || !string.Equals(parsed.Address, address, StringComparison.Ordinal)) throw InvalidValue();
        return address;
    }

    public static bool IsRevision(string value) => RevisionPattern().IsMatch(value);

    private static void ValidateScalars(string value, int min, int max)
    {
        var remaining = value.AsSpan();
        var count = 0;
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var rune, out var consumed) != OperationStatus.Done || rune.Value == 0 || ++count > max)
                throw InvalidValue();
            remaining = remaining[consumed..];
        }
        if (count < min) throw InvalidValue();
    }

    private static ProfileInputException InvalidRequest() => new("profile_request_invalid", 400);
    private static ProfileInputException InvalidValue() => new("profile_value_invalid", 422);

    [GeneratedRegex(@"\A""(0|[a-f0-9]{32})""\z", RegexOptions.CultureInvariant)]
    private static partial Regex RevisionPattern();
    internal static async Task<string> ReadJsonAsync(HttpRequest request, CancellationToken ct)
    {
        if (!Microsoft.Net.Http.Headers.MediaTypeHeaderValue.TryParse(request.ContentType, out var media)
            || !string.Equals(media.MediaType.Value, "application/json", StringComparison.OrdinalIgnoreCase)
            || (media.Charset.HasValue && !string.Equals(media.Charset.Value?.Trim('"'), "utf-8", StringComparison.OrdinalIgnoreCase))
            || request.Headers.ContentEncoding.Any(value => !string.Equals(value, "identity", StringComparison.OrdinalIgnoreCase)))
            throw new ProfileInputException("profile_request_invalid", 415);
        if (request.ContentLength > SelfProfileInput.MaxJsonBytes)
            throw new ProfileInputException("profile_request_too_large", 413);
        using var body = new MemoryStream();
        var buffer = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            while (true)
            {
                var count = await request.Body.ReadAsync(buffer.AsMemory(0,
                    Math.Min(buffer.Length, SelfProfileInput.MaxJsonBytes - (int)body.Length + 1)), ct);
                if (count == 0) break;
                if (body.Length + count > SelfProfileInput.MaxJsonBytes)
                    throw new ProfileInputException("profile_request_too_large", 413);
                body.Write(buffer, 0, count);
            }
            try { return new UTF8Encoding(false, true).GetString(body.GetBuffer(), 0, (int)body.Length); }
            catch (DecoderFallbackException) { throw new ProfileInputException("profile_request_invalid", 400); }
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

}
