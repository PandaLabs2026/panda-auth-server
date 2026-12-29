namespace PandaAuth.Server.Configuration;

internal static class PrivateInputFile
{
    internal static string Require(string? file, long limit)
    {
        if (!OperatingSystem.IsLinux() || string.IsNullOrWhiteSpace(file) || !Path.IsPathFullyQualified(file) ||
            !File.Exists(file) || new FileInfo(file) is not { LinkTarget: null, Length: > 0 } info || info.Length > limit ||
            (File.GetUnixFileMode(file) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidOperationException("A private input file is required.");
        return file;
    }
}
