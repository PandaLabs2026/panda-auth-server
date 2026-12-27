using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Persistence;
using PandaAuth.Server.Infrastructure.Security;

namespace PandaAuth.Server.Features.Account;

internal sealed record AccountEntryPage(string Path, string? Product, string? Home, string? Stamp,
    bool Email = true, bool Confirm = false, bool Totp = false, bool Recovery = false, int Status = 200);

// MVC validates the antiforgery token before this filter. Only the holder of the
// current form and cookie may advance the row. GET does not rotate its version.
[AttributeUsage(AttributeTargets.Method)]
internal sealed class AccountEntryStepAttribute : Attribute, IAsyncActionFilter
{
    private static bool SameOrigin(IHeaderDictionary headers)
    {
        if (headers.TryGetValue("Sec-Fetch-Site", out var site) && site != "same-origin") return false;
        if (!headers.TryGetValue("Origin", out var origin) || origin == "https://account.pandacloud.cc") return true;
        // A no-referrer HTML form navigation can carry Origin: null. Keep
        // antiforgery and the version stamp mandatory in this branch too.
        return origin == "null" && site == "same-origin" && headers["Sec-Fetch-Mode"] == "navigate" &&
               headers["Sec-Fetch-Dest"] == "document";
    }

    public async Task OnActionExecutionAsync(ActionExecutingContext action, ActionExecutionDelegate next)
    {
        var context = action.HttpContext;
        AccountEntryFlow.Headers(context.Response);
        var request = context.Request;
        if (!BrowserLogin.IsAccount(request) || request.QueryString.HasValue || action.Controller is not Controller controller)
        {
            action.Result = new NotFoundResult();
            return;
        }
        var post = HttpMethods.IsPost(request.Method);
        if (post && !SameOrigin(request.Headers))
        {
            action.Result = new StatusCodeResult(StatusCodes.Status403Forbidden);
            return;
        }
        var policy = AccountEntryPolicy.Read(context);
        IActionResult Render(string path, string? stamp = null, int status = 200,
            bool confirm = false, LoginMfaChallengeViewModel? challenge = null)
        {
            var page = new AccountEntryPage(path, policy?.DisplayName, policy?.Home, stamp,
                policy?.Email == true || AccountEmailLogin.UsesEmail(context.RequestServices.GetRequiredService<IConfiguration>(), AccountAudience.Public),
                confirm, challenge?.HasTotp == true, challenge?.HasRecoveryCodes == true, status);
            var result = controller.View("~/Views/Shared/AccountEntry.cshtml", page);
            result.StatusCode = status;
            return result;
        }

        ActionExecutedContext? executed = null;
        try
        {
            if (policy is null) { action.Result = Render(AccountEntryFlow.Error, status: 410); return; }
            var store = context.RequestServices.GetRequiredService<AccountEntryStore>();
            var ct = context.RequestAborted;
            var slots = AccountEntryFlow.Slots(request);
            var rows = new List<AccountEntryRecord>();
            if (slots.Length > 4)
            {
                foreach (var slot in slots) context.Response.Cookies.Delete(slot, AccountEntryFlow.Options);
                action.Result = Render(AccountEntryFlow.Error, status: 410);
                return;
            }
            foreach (var slot in slots)
            {
                if (await AccountEntryFlow.ReadAsync(context, slot) is { } row)
                    rows.Add(row);
                else
                    context.Response.Cookies.Delete(slot, AccountEntryFlow.Options);
            }
            if (rows.Count == 0)
            {
                action.Result = Render(AccountEntryFlow.Error, status: slots.Length == 0 && request.Path == "/account/entry/entry-error" ? 503 : 410);
                return;
            }
            var stamp = rows.Count == 1 ? rows[0].Version.ToString("N") :
                AccountEntryStore.Hash(string.Join(".", rows.Select(r => r.Version.ToString("N"))));
            var fields = post ? await request.ReadFormAsync(ct) : null;
            var command = fields?["EntryAction"].ToString() ?? "";
            if (rows.Any(r => r.Busy) || (post && fields!["EntryStamp"] != stamp))
            {
                action.Result = Render(AccountEntryFlow.Error, status: 409);
                return;
            }
            if (request.Path == "/account/entry/entry-error" || slots.Length != 1)
            {
                if (request.Path != "/account/entry/entry-error") { action.Result = controller.LocalRedirect(AccountEntryFlow.Error); return; }
                if (!post) { action.Result = Render(AccountEntryFlow.Error, stamp); return; }
                if (command != "cancel") { action.Result = controller.BadRequest(); return; }
            }
            if (command == "cancel")
            {
                if (!await store.CancelAsync(rows, ct)) { action.Result = Render(AccountEntryFlow.Error, status: 409); return; }
                foreach (var slot in slots) context.Response.Cookies.Delete(slot, AccountEntryFlow.Options);
                action.Result = controller.Redirect(policy.Home);
                return;
            }

            var current = rows[0];
            if (store.Open<AccountEntryFlow>(current) is not { Ticket: null } flow || !flow.Valid(context) ||
                await context.RequestServices.GetRequiredService<AccountAdmission>().ResolveAsync(policy.ClientId, ct) != AccountAudience.Public)
            {
                action.Result = Render(AccountEntryFlow.Error, status: 410);
                return;
            }
            if (request.Path != "/account/entry" + flow.Path)
            {
                action.Result = Render(AccountEntryFlow.Error, status: 409);
                return;
            }
            if (post && !await store.ClaimAsync(current, ct)) { action.Result = Render(AccountEntryFlow.Error, status: 409); return; }
            context.Items[typeof(AccountEntryFlow)] = flow;
            IActionResult? outcome;
            if ((command == "login" && flow.Path != "/login") || (command == "forgot" && flow.Path == "/login"))
            {
                flow.Path = command == "forgot" ? "/forgot-password" : "/login";
                flow.Registration = flow.Address = flow.Mfa = null;
                flow.Challenge = null;
                outcome = controller.LocalRedirect(flow.Path);
            }
            else if (command.Length > 0 && !(command == "resend" && flow.Path == "/register" && flow.Challenge.HasValue) &&
                     !(command == "recovery" && flow.Path == "/verify"))
                outcome = controller.BadRequest();
            else
            {
                executed = await next();
                if (executed.Exception is { } error)
                {
                    if (AccountEntryFlow.StoreFailure(error))
                    {
                        executed.ExceptionHandled = true;
                        executed.Result = Render(AccountEntryFlow.Error, status: 503);
                    }
                    return;
                }
                outcome = executed.Result;
            }
            if (post && !await store.AdvanceAsync(current, flow, ct))
                outcome = Render(AccountEntryFlow.Error, status: 409);
            else if (outcome is ViewResult view)
                outcome = Render(flow.Path, current.Version.ToString("N"), view.StatusCode ?? 200,
                    flow.Challenge.HasValue, view.Model as LoginMfaChallengeViewModel);
            else if (outcome is StatusCodeResult status)
                outcome = Render(AccountEntryFlow.Error, status: status.StatusCode);
            if (executed is not null) executed.Result = outcome;
            else action.Result = outcome;
        }
        catch (Exception error) when (AccountEntryFlow.StoreFailure(error))
        {
            var unavailable = Render(AccountEntryFlow.Error, status: 503);
            if (executed is not null) executed.Result = unavailable;
            else action.Result = unavailable;
        }
    }
}
