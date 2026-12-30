extern alias IdentityWorkspace;

using Microsoft.AspNetCore.Http;
using System.Net;
using System.Text;
using PandaAuth.Shared;
using Xunit;
using Workspace = IdentityWorkspace::Program;

namespace PandaAuth.Tests;

public class IdentityWorkspaceReadTests
{
    [Theory]
    [InlineData("", null, false, "")]
    [InlineData("?page=2", null, false, "?page=2")]
    [InlineData("", "query=test", false, null)]
    [InlineData("?page=2", "status=Active", false, null)]
    [InlineData("", "", false, null)]
    [InlineData("?query=test", null, false, null)]
    [InlineData("?query=test", "status=Active", true, null)]
    [InlineData("?page=2&Status=Active", null, false, null)]
    [InlineData("?page=2", "status=Active", true, "?page=2&status=Active")]
    [InlineData("", "query=test", true, "?query=test")]
    [InlineData("", "query=test&query=test", true, null)]
    [InlineData("", "status=unknown", true, null)]
    public void UserListOnlyForwardsApprovedFilters(string query, string? filter, bool enabled, string? suffix)
    {
        var request = new DefaultHttpContext().Request;
        request.QueryString = new QueryString(query);
        if (filter is not null) request.Headers[Workspace.UserFilterHeader] = filter;
        var path = Workspace.ReadPath(request, "users", PandaAuthAdminApi.UsersV2, enabled, out var filtered);
        Assert.Equal(suffix is null ? null : PandaAuthAdminApi.UsersV2 + suffix, path);
        if (path is not null) Assert.Equal(filter is not null, filtered);
    }

    [Theory]
    [InlineData("", null, 503)]
    [InlineData("?page=2", "private, no-cache", 503)]
    [InlineData("?query=test", "private, note=\"no-store\"", 503)]
    [InlineData("?status=Active", "no-store=1", 503)]
    [InlineData("?page=2&status=Active", "no-store, bad directive", 503)]
    [InlineData("", "no-store,no-cache", 200)]
    [InlineData("?page=2&query=test", "private, NO-STORE", 200)]
    public async Task UsersRequireExplicitNoStore(string query, string? cacheControl, int expected)
    {
        using var response = JsonResponse(HttpStatusCode.OK);
        if (cacheControl is not null)
            Assert.True(response.Headers.TryAddWithoutValidation("Cache-Control", cacheControl));

        var result = await Workspace.ReadAdminResponseAsync(Endpoint(PandaAuthAdminApi.UsersV2 + query),
            response, CancellationToken.None);

        Assert.Equal(expected, result.Status);
        if (expected == 200) Assert.Equal("{}"u8.ToArray(), result.Body);
        else Assert.Null(result.Body);
    }

    [Theory]
    [InlineData("no-store", 200)]
    [InlineData("no-store, bad directive", 503)]
    public async Task UsersCheckAllCacheControlLines(string second, int expected)
    {
        using var response = JsonResponse(HttpStatusCode.OK);
        Assert.True(response.Headers.TryAddWithoutValidation("Cache-Control", new[] { "private", second }));
        var result = await Workspace.ReadAdminResponseAsync(Endpoint(PandaAuthAdminApi.UsersV2),
            response, CancellationToken.None);
        Assert.Equal(expected, result.Status);
        Assert.Equal(expected == 200, result.Body is not null);
    }

    [Fact]
    public async Task NoStoreDoesNotAllowNonJsonUsers()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("other") };
        response.Headers.CacheControl = new() { NoStore = true };
        var result = await Workspace.ReadAdminResponseAsync(Endpoint(PandaAuthAdminApi.UsersV2),
            response, CancellationToken.None);
        Assert.Equal(503, result.Status);
        Assert.Null(result.Body);
    }

    [Theory]
    [InlineData(PandaAuthAdminApi.UsersV2, 401, 401)]
    [InlineData(PandaAuthAdminApi.UsersV2, 403, 403)]
    [InlineData(PandaAuthAdminApi.UsersV2, 500, 503)]
    [InlineData(PandaAuthAdminApi.Session, 200, 200)]
    [InlineData(PandaAuthAdminApi.Roles, 200, 200)]
    public async Task OtherReadsAndErrorsKeepTheirStatus(string path, int upstream, int expected)
    {
        using var response = JsonResponse((HttpStatusCode)upstream);
        var result = await Workspace.ReadAdminResponseAsync(Endpoint(path), response, CancellationToken.None);
        Assert.Equal(expected, result.Status);
        Assert.Equal(expected == 200, result.Body is not null);
    }

    private static Uri Endpoint(string path) => new(new Uri("http://localhost/"), path);
    private static HttpResponseMessage JsonResponse(HttpStatusCode status) =>
        new(status) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
}
