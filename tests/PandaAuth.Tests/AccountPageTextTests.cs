using Microsoft.AspNetCore.Http;
using PandaAuth.Server.Features.Account;
using Xunit;

namespace PandaAuth.Tests;

public sealed class AccountPageTextTests
{
    [Theory]
    [InlineData("https", "account.pandacloud.cc", "en-US,zh;q=0.5", "en", "Sign in")]
    [InlineData("https", "account.pandacloud.cc", "en;q=0,zh", "zh-CN", "登录")]
    [InlineData("https", "account.pandacloud.cc", "", "zh-CN", "登录")]
    [InlineData("https", "auth.pandacloud.cc", "en", "zh-CN", "登录")]
    [InlineData("http", "account.pandacloud.cc", "en", "zh-CN", "登录")]
    public void Only_https_account_pages_use_the_request_preference(
        string scheme, string host, string languages, string language, string title)
    {
        var request = new DefaultHttpContext().Request;
        request.Scheme = scheme;
        request.Host = new HostString(host);
        request.Headers.AcceptLanguage = languages;
        var copy = new AccountPageText(request);
        Assert.Equal(language, copy.Language);
        Assert.Equal(title, copy.T("登录"));
        Assert.Equal("Panda Account", copy.T("Panda Account"));
    }

    [Theory]
    [InlineData("account.pandacloud.cc", "navigate", "zh-CN", "zh-CN")]
    [InlineData("account.pandacloud.cc", "navigate", "invalid", "en")]
    [InlineData("account.pandacloud.cc", "cors", "zh-CN", "en")]
    [InlineData("auth.pandacloud.cc", "navigate", "zh-CN", "en")]
    public void Only_account_navigations_use_the_form_hint(string host, string mode, string hint, string expected)
    {
        var request = new DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new HostString(host);
        request.Headers.AcceptLanguage = "en-US";
        request.Headers["Sec-Fetch-Mode"] = mode;
        request.Headers.Cookie = "panda.entry.lang=" + hint;
        Assert.Equal(expected, AccountPageText.PreferredLocale(request));
    }
}
