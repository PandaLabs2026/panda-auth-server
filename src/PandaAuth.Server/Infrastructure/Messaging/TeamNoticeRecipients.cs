using System.Net.Mail;

namespace PandaAuth.Server.Infrastructure.Messaging;

// Keep invitation authorization separate from a verified subject's security notices.
internal sealed class TeamNoticeRecipients
{
    private readonly HashSet<string> invitations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> subjects = new(StringComparer.Ordinal);

    private TeamNoticeRecipients() { }
    internal bool AllowsInvite(string? email) => email is not null && invitations.Contains(email);
    internal bool AllowsSubject(string subject, string? email) =>
        subjects.TryGetValue(subject, out var approved) && approved == email;

    internal static bool ValidSubject(string? subject) =>
        subject is { Length: > 0 and <= 255 } && subject.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static string PrivateFile(string? file, long limit)
    {
        if (!OperatingSystem.IsLinux() || string.IsNullOrWhiteSpace(file) || !Path.IsPathFullyQualified(file) ||
            !File.Exists(file) || new FileInfo(file) is not { LinkTarget: null, Length: > 0 } info || info.Length > limit ||
            (File.GetUnixFileMode(file) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidOperationException("A private team notice file is required.");
        return file;
    }

    internal static TeamNoticeRecipients Load(string? file)
    {
        var recipients = new TeamNoticeRecipients();
        foreach (var line in File.ReadLines(PrivateFile(file, 1024 * 1024)))
        {
            var fields = line.Split('\t');
            var email = fields[^1];
            if (email.Length is 0 or > 254 || email.Contains('*') || email.Any(char.IsControl) ||
                !MailAddress.TryCreate(email, out var parsed) || parsed.Address != email ||
                !(fields switch
                {
                    ["invite", _] => recipients.invitations.Add(email),
                    ["subject", var subject, _] when ValidSubject(subject) => recipients.subjects.TryAdd(subject, email),
                    _ => false
                }))
                throw new InvalidOperationException("Invalid team notice roster.");
        }
        if (recipients.invitations.Count + recipients.subjects.Count == 0)
            throw new InvalidOperationException("Empty team notice roster.");
        return recipients;
    }
}
