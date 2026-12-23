using PandaAuth.Shared;

namespace PandaAuth.Server.Features.SessionState;

// Hints for display only. Never keep the source text or use these values to authorize a session.
internal static class BrowserCategories
{
    internal static (SessionSystem? System, SessionBrowser? Browser) Read(string agent)
    {
        if (agent.Length is 0 or > 1024) return (null, null);
        bool Has(string marker) => agent.Contains(marker, StringComparison.OrdinalIgnoreCase);
        SessionSystem? system = Has("Android") ? SessionSystem.Android
            : Has("iPhone") || Has("iPad") || Has("iPod") ? SessionSystem.IOS
            : Has("CrOS ") ? SessionSystem.ChromeOS
            : Has("Windows NT ") ? SessionSystem.Windows
            : Has("Macintosh") ? SessionSystem.MacOS
            : Has("Linux") ? SessionSystem.Linux : null;
        SessionBrowser? browser = Has("Edg/") || Has("EdgiOS/") || Has("EdgA/") ? SessionBrowser.Edge
            : Has("OPR/") ? SessionBrowser.Opera
            : Has("Firefox/") || Has("FxiOS/") ? SessionBrowser.Firefox
            : Has("Chrome/") || Has("CriOS/") ? SessionBrowser.Chrome
            : Has("Safari/") && Has("Version/") ? SessionBrowser.Safari : null;
        return (system, browser);
    }
}
