using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Infrastructure.Security;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PandaAuth.Server.Infrastructure.Messaging;
using Xunit;

namespace PandaAuth.Tests;

public sealed class NotifyEmailSenderTests
{
    private static Task<SecurityProtocolFixture> WithNotifyAsync(HttpMessageHandler gateway) =>
        SecurityProtocolFixture.CreateAsync(services =>
        {
            // Keep the production typed sender. Only the outbound HTTP transport is replaced.
            services.PostConfigure<HttpClientFactoryOptions>(nameof(IEmailSender), options =>
            {
                options.HttpMessageHandlerBuilderActions.Clear();
                options.HttpMessageHandlerBuilderActions.Add(builder => builder.PrimaryHandler = gateway);
            });
        }, new Dictionary<string, string>
        {
            ["Email:Transport"] = "Notify",
            ["Auth:Issuer"] = "https://auth.pandacloud.cc/",
            ["Auth:HttpsRequired"] = "true",
            ["Email:NotifyUrl"] = "https://notify.example.invalid",
            ["Email:NotifyTenantId"] = "fixture-public",
            ["Email:NotifyClientCertificateFile"] = "test-client",
            ["Auth:PasswordWorkLimitEnabled"] = "false",
        }, environmentName: "Production");

    [PostgresFact]
    public async Task Pending_activation_uses_the_saved_proof_and_stays_neutral_if_delivery_is_refused()
    {
        const string address = "pending@example.test";
        const string refused = "refused@example.test";
        var calls = new List<(string Path, JsonElement Payload)>();
        await using var fixture = await WithNotifyAsync(new StubHandler(request =>
        {
            var path = request.RequestUri!.AbsolutePath;
            var body = JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            calls.Add((path, body));
            if (path != "/v1/messages" || body.GetProperty("to").GetString() == refused)
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            return new HttpResponseMessage(HttpStatusCode.Accepted)
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { messageId = Guid.NewGuid(), status = "pending", replayed = false })
            };
        }));
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<AccountVerificationService>();
        await using var db = fixture.Context();
        foreach (var email in new[] { address, refused })
            db.Users.Add(new PandaUser { Email = email, NormalizedEmail = email.ToUpperInvariant(), EmailActivationPending = true });
        await db.SaveChangesAsync();

        var neutral = await service.BeginActivationAsync("absent@example.test");
        Assert.True(neutral.Succeeded);
        Assert.Empty(calls);
        Assert.Equal(neutral, await service.BeginActivationAsync(address));
        Assert.Equal(neutral, await service.BeginActivationAsync(address));
        var (path, body) = Assert.Single(calls);
        var proof = await db.PasswordResetRequests.SingleAsync(r => r.SubjectId != null);
        Assert.Equal(PasswordResetPurpose.AdminActivation, proof.Purpose);
        Assert.Equal("/v1/messages", path);
        Assert.Equal("panda-auth", body.GetProperty("product").GetString());
        Assert.Equal("account-activation", body.GetProperty("templateKey").GetString());
        Assert.Contains(body.GetProperty("locale").GetString(), new[] { "en", "zh-CN" });
        Assert.Equal(address, body.GetProperty("to").GetString());
        Assert.Equal($"auth-activation:{proof.Id:N}", body.GetProperty("idempotencyKey").GetString());
        Assert.False(body.TryGetProperty("html", out _) || body.TryGetProperty("text", out _) || body.TryGetProperty("subject", out _));
        var variable = Assert.Single(body.GetProperty("variables").EnumerateObject());
        Assert.Equal("token", variable.Name);
        var code = variable.Value.GetString()!;
        Assert.True((await service.ConsumeActivationAsync(address, code, "Activated!Pass123")).Succeeded);
        Assert.False((await service.ConsumeActivationAsync(address, code, "Another!Pass123")).Succeeded);
        Assert.True(await db.Users.AnyAsync(u => u.Email == address && !u.EmailActivationPending && u.EmailConfirmed));

        Assert.Equal(neutral, await service.BeginActivationAsync(refused));
        Assert.Equal(2, calls.Count);
        Assert.Equal("/v1/messages", calls[1].Path);
        Assert.True(await db.Users.AnyAsync(u => u.Email == refused && u.EmailActivationPending && !u.EmailConfirmed));
    }

    [Fact]
    public async Task Activation_requires_a_proof_id_and_a_confirmed_notify_receipt()
    {
        var calls = 0;
        using var http = new HttpClient(new StubHandler(_ =>
        {
            calls++;
            return new HttpResponseMessage(HttpStatusCode.Accepted)
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { messageId = Guid.Empty, status = "pending", replayed = false })
            };
        }));
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrl = "https://notify.example", NotifyTenantId = "account-test",
            NotifyClientCertificateFile = "test-client"
        }), NullLogger<NotifyEmailSender>.Instance);
        Task Send(Guid id) => sender.SendAdminActivationAsync("pending@example.test", "fixture-code", id, default);
        await Assert.ThrowsAsync<ArgumentException>(() => Send(Guid.Empty));
        Assert.Equal(0, calls);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Send(Guid.NewGuid()));
        Assert.Equal(1, calls);
    }

    [PostgresFact]
    public async Task Public_registration_uses_the_confirmation_template_and_the_persisted_challenge_id()
    {
        var calls = new List<(string Path, JsonElement Payload)>();
        var message = Guid.NewGuid();
        var gateway = new StubHandler(request =>
        {
            calls.Add((request.RequestUri!.AbsolutePath,
                JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult())));
            return new HttpResponseMessage(HttpStatusCode.Accepted)
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { messageId = message, status = "pending", replayed = false })
            };
        });
        await using var fixture = await WithNotifyAsync(gateway);
        await using var scope = fixture.Host.Services.CreateAsyncScope();
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("account.pandacloud.cc");
        context.Request.Headers.AcceptLanguage = "en-US";
        scope.ServiceProvider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
        var sender = Assert.IsType<NotifyEmailSender>(scope.ServiceProvider.GetRequiredService<IEmailSender>());
        var registration = scope.ServiceProvider.GetRequiredService<PublicRegistrationService>();
        const string address = "signup@example.test";
        var id = await registration.BeginAsync(Guid.NewGuid(), address, scoped: false, default);
        var first = Assert.Single(calls);
        Assert.Equal("/v1/messages", first.Path);
        Assert.Equal("email-confirmation", first.Payload.GetProperty("templateKey").GetString());
        Assert.Equal("en", first.Payload.GetProperty("locale").GetString());
        Assert.Equal($"auth-registration:{id:N}", first.Payload.GetProperty("idempotencyKey").GetString());
        var code = first.Payload.GetProperty("variables").GetProperty("token").GetString()!;
        Assert.Equal(32, code.Length);
        Assert.False(first.Payload.TryGetProperty("html", out _));
        context.Request.Headers["Sec-Fetch-Mode"] = "navigate";
        context.Request.Headers.Cookie = "panda.entry.lang=zh-CN";
        var second = await registration.BeginAsync(Guid.NewGuid(), address, scoped: false, default);
        Assert.Equal(2, calls.Count);
        Assert.NotEqual(id, second);
        Assert.Equal("zh-CN", calls[1].Payload.GetProperty("locale").GetString());
        Assert.Equal($"auth-registration:{second:N}", calls[1].Payload.GetProperty("idempotencyKey").GetString());
        Assert.NotEqual(code, calls[1].Payload.GetProperty("variables").GetProperty("token").GetString());
        context.Request.Headers.Cookie = "panda.entry.lang=en";
        await sender.SendPublicRegistrationAsync(address, code, id, default);
        Assert.Equal(3, calls.Count);
        Assert.True(JsonElement.DeepEquals(first.Payload, calls[2].Payload));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            sender.SendPublicRegistrationAsync(address, code, Guid.Empty, default));
        Assert.Equal(3, calls.Count);
    }

    [Fact]
    public async Task Sends_raw_transactional_payload_to_the_gateway()
    {
        HttpRequestMessage? captured = null;
        string? body = null;
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        try
        {
            var options = new EmailOptions
            {
                Transport = "Notify",
                NotifyUrl = "https://notify.example",
                NotifyTenantId = "t0000",
                NotifyProducer = "panda-auth-server",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(request =>
            {
                captured = request;
                body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await sender.SendAsync("person@example.test", "Subject", "<p>Hello <strong>person</strong></p>", CancellationToken.None);

            Assert.NotNull(captured);
            Assert.Equal("https://notify.example/v1/messages/raw", captured!.RequestUri!.ToString());
            Assert.Equal("Bearer", captured.Headers.Authorization!.Scheme);
            Assert.Equal("test-token", captured.Headers.Authorization.Parameter);
            Assert.Equal("panda-auth-server", captured.Headers.GetValues("X-Notify-Producer").Single());
            using var document = JsonDocument.Parse(body!);
            var root = document.RootElement;
            Assert.Equal("t0000", root.GetProperty("tenantId").GetString());
            Assert.Equal("panda-auth", root.GetProperty("product").GetString());
            Assert.Equal("person@example.test", root.GetProperty("to").GetString());
            Assert.Equal("Subject", root.GetProperty("subject").GetString());
            Assert.Contains("Hello person", root.GetProperty("text").GetString()!);
            Assert.Contains("<strong>", root.GetProperty("html").GetString()!);
            Assert.StartsWith("auth:", root.GetProperty("idempotencyKey").GetString()!);
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Non_success_gateway_response_fails_the_send()
    {
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        try
        {
            var options = new EmailOptions
            {
                NotifyUrl = "https://notify.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sender.SendAsync("person@example.test", "Subject", "<p>Body</p>", CancellationToken.None));
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Fails_over_to_the_next_endpoint_on_5xx_with_the_same_idempotency_key()
    {
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        var requests = new List<(string Host, string Key)>();
        try
        {
            var options = new EmailOptions
            {
                NotifyUrls = "https://primary.example, https://standby.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(request =>
            {
                var body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                using var document = JsonDocument.Parse(body);
                requests.Add((request.RequestUri!.Host, document.RootElement.GetProperty("idempotencyKey").GetString()!));
                return request.RequestUri!.Host == "primary.example"
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : new HttpResponseMessage(HttpStatusCode.Accepted);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await sender.SendAsync("person@example.test", "Subject", "<p>Body</p>", CancellationToken.None);

            Assert.Equal(2, requests.Count);
            Assert.Equal("primary.example", requests[0].Host);
            Assert.Equal("standby.example", requests[1].Host);
            Assert.Equal(requests[0].Key, requests[1].Key);
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Does_not_fail_over_on_a_client_error()
    {
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        var requests = 0;
        try
        {
            var options = new EmailOptions
            {
                NotifyUrls = "https://primary.example,https://standby.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(_ =>
            {
                requests++;
                return new HttpResponseMessage(HttpStatusCode.BadRequest);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sender.SendAsync("person@example.test", "Subject", "<p>Body</p>", CancellationToken.None));

            Assert.Equal(1, requests);
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Password_reset_notice_uses_the_template_endpoint()
    {
        HttpRequestMessage? captured = null;
        string? body = null;
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        try
        {
            var options = new EmailOptions
            {
                NotifyUrl = "https://notify.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(request =>
            {
                captured = request;
                body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await sender.SendPasswordResetNoticeAsync("person@example.test", CancellationToken.None);

            Assert.NotNull(captured);
            Assert.Equal("https://notify.example/v1/messages", captured!.RequestUri!.ToString());
            using var document = JsonDocument.Parse(body!);
            var root = document.RootElement;
            Assert.Equal("panda-auth", root.GetProperty("product").GetString());
            Assert.Equal("t0000", root.GetProperty("tenantId").GetString());
            Assert.Equal("password-reset-notice", root.GetProperty("templateKey").GetString());
            Assert.Equal("zh-CN", root.GetProperty("locale").GetString());
            Assert.Empty(root.GetProperty("variables").EnumerateObject());
            Assert.StartsWith("auth:", root.GetProperty("idempotencyKey").GetString()!);
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Token_emails_use_template_endpoints_and_variables()
    {
        var captures = new List<(string Path, string Key, string Token)>();
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        try
        {
            var options = new EmailOptions
            {
                NotifyUrl = "https://notify.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(request =>
            {
                using var document = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
                var root = document.RootElement;
                captures.Add((
                    request.RequestUri!.AbsolutePath,
                    root.GetProperty("templateKey").GetString()!,
                    root.GetProperty("variables").GetProperty("token").GetString()!));
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await sender.SendEmailConfirmationAsync("person@example.test", "tok-1", CancellationToken.None);
            await sender.SendEmailChangeConfirmationAsync("person@example.test", "tok-2", CancellationToken.None);
            await sender.SendPasswordResetTokenAsync("person@example.test", "tok-3", CancellationToken.None);

            await sender.SendCurrentEmailProofAsync("person@example.test", "tok-4", CancellationToken.None);
            Assert.Equal(4, captures.Count);
            Assert.All(captures, item => Assert.Equal("/v1/messages", item.Path));
            Assert.Equal(
                new[] { "email-confirmation", "email-change", "password-reset-token", "email-change-current" },
                captures.Select(item => item.Key));
            Assert.Equal(new[] { "tok-1", "tok-2", "tok-3", "tok-4" }, captures.Select(item => item.Token));
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Fact]
    public async Task Email_change_notice_uses_the_template_endpoint()
    {
        string? path = null;
        string? key = null;
        var tokenFile = Path.Combine(Path.GetTempPath(), $"notify-token-{Guid.NewGuid():N}");
        File.WriteAllText(tokenFile, "test-token");
        try
        {
            var options = new EmailOptions
            {
                NotifyUrl = "https://notify.example",
                NotifyTenantId = "t0000",
                NotifyTokenFile = tokenFile,
            };
            var handler = new StubHandler(request =>
            {
                using var document = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
                path = request.RequestUri!.AbsolutePath;
                key = document.RootElement.GetProperty("templateKey").GetString();
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            });
            var sender = new NotifyEmailSender(
                new HttpClient(handler),
                Options.Create(options),
                NullLogger<NotifyEmailSender>.Instance);

            await sender.SendEmailChangeNoticeAsync("person@example.test", CancellationToken.None);

            Assert.Equal("/v1/messages", path);
            Assert.Equal("email-change-notice", key);
        }
        finally
        {
            File.Delete(tokenFile);
        }
    }

    [Theory]
    [InlineData("en", "en")]
    [InlineData("zh-CN", "zh-CN")]
    [InlineData("zh;q=0.2,en-GB;q=0.9", "en")]
    [InlineData("fr, en;q=0", "zh-CN")]
    [InlineData("unknown", "zh-CN")]
    [InlineData("", "zh-CN")]
    public async Task Credential_templates_use_only_supported_languages(string languages, string expected)
    {
        var locales = new List<string>();
        using var handler = new StubHandler(request =>
        {
            var payload = JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            locales.Add(payload.GetProperty("locale").GetString()!);
            return new HttpResponseMessage(HttpStatusCode.Accepted);
        });
        using var http = new HttpClient(handler);
        var context = new DefaultHttpContext();
        context.Request.Headers.AcceptLanguage = languages;
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrls = "https://example.test", NotifyTenantId = "t0000", NotifyClientCertificateFile = "test-client",
        }), NullLogger<NotifyEmailSender>.Instance, new HttpContextAccessor { HttpContext = context });
        const string email = "fixture@example.test";
        await sender.SendEmailConfirmationAsync(email, "fixture", default);
        await sender.SendCurrentEmailProofAsync(email, "fixture", default);
        await sender.SendEmailChangeConfirmationAsync(email, "fixture", default);
        await sender.SendEmailChangeNoticeAsync(email, default);
        await sender.SendPasswordResetTokenAsync(email, "fixture", default);
        await sender.SendPasswordResetNoticeAsync(email, default);
        await sender.SendProfileContactVerificationAsync(email, "fixture", Guid.NewGuid(), default);
        Assert.Equal(7, locales.Count);
        Assert.All(locales, locale => Assert.Equal(expected, locale));
    }

    [Theory]
    [InlineData(AccountNotice.PasswordChanged, "password-change-notice")]
    [InlineData(AccountNotice.AuthenticatorChanged, "authenticator-change-notice")]
    [InlineData(AccountNotice.RecoveryCodesGenerated, "recovery-codes-generated-notice")]
    [InlineData(AccountNotice.RecoveryCodeUsed, "recovery-code-used-notice")]
    [InlineData(AccountNotice.OtherDevicesSignedOut, "other-devices-signed-out-notice")]
    public async Task Security_notices_bind_one_delivery_to_both_transports(AccountNotice notice, string key)
    {
        var attempts = new List<JsonElement>();
        using var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/messages", request.RequestUri!.AbsolutePath);
            attempts.Add(JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult()));
            return new HttpResponseMessage(attempts.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.Accepted);
        });
        using var http = new HttpClient(handler);
        var context = new DefaultHttpContext();
        context.Request.Headers.AcceptLanguage = "en";
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrls = "https://first.example,https://second.example", NotifyTenantId = "t0000",
            NotifyClientCertificateFile = "test-client",
        }), NullLogger<NotifyEmailSender>.Instance, new HttpContextAccessor { HttpContext = context });
        var service = new AccountSecurityNotices(sender, NullLogger<AccountSecurityNotices>.Instance);
        var user = new PandaAuth.Server.Domain.PandaUser { Email = "fixture@example.test" };
        await service.SendAsync(user, notice);
        Assert.Empty(attempts);
        user.EmailConfirmed = true;
        await service.SendAsync(user, notice);
        Assert.Equal(2, attempts.Count);
        var delivery = attempts[0].GetProperty("idempotencyKey").GetString();
        Assert.Matches("^auth-notice:[a-f0-9]{32}$", delivery);
        Assert.All(attempts, payload =>
        {
            Assert.Equal("en", payload.GetProperty("locale").GetString());
            Assert.Equal(key, payload.GetProperty("templateKey").GetString());
            Assert.Equal("panda-auth", payload.GetProperty("product").GetString());
            Assert.Equal(user.Email, payload.GetProperty("to").GetString());
            Assert.Empty(payload.GetProperty("variables").EnumerateObject());
            Assert.Equal(delivery, payload.GetProperty("idempotencyKey").GetString());
        });
    }

    [Fact]
    public async Task Transport_failure_does_not_repeat_or_roll_back_a_completed_action()
    {
        var calls = 0;
        using var handler = new StubHandler(_ =>
        {
            calls++;
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        });
        using var http = new HttpClient(handler);
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrl = "https://notify.example", NotifyTenantId = "t0000", NotifyClientCertificateFile = "test-client",
        }), NullLogger<NotifyEmailSender>.Instance);
        var service = new AccountSecurityNotices(sender, NullLogger<AccountSecurityNotices>.Instance);
        await service.SendAsync(new PandaAuth.Server.Domain.PandaUser
        {
            Email = "member@example.test", EmailConfirmed = true,
        }, AccountNotice.PasswordChanged);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task New_environment_notice_uses_only_the_committed_event_and_verified_recipient()
    {
        var attempts = new List<JsonElement>();
        var messageId = Guid.NewGuid();
        using var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/messages", request.RequestUri!.AbsolutePath);
            attempts.Add(JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult()));
            if (attempts.Count == 1) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (attempts.Count == 2) return new HttpResponseMessage(HttpStatusCode.OK);
            return new HttpResponseMessage(HttpStatusCode.Accepted)
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { messageId, status = "pending", replayed = attempts.Count == 4 })
            };
        });
        using var http = new HttpClient(handler);
        var sender = new NotifyEmailSender(http, Options.Create(new EmailOptions
        {
            NotifyUrl = "https://notify.example", NotifyTenantId = "account-test",
            NotifyClientCertificateFile = "test-client"
        }), NullLogger<NotifyEmailSender>.Instance);
        const string address = "fixture@example.test";
        var user = new PandaAuth.Server.Domain.PandaUser { Email = address };
        var id = Guid.NewGuid();
        Task<bool> Deliver(Guid eventId) => sender.SendNewEnvironmentLoginAsync(
            user, eventId, user.Id, address, "en", CancellationToken.None);
        Assert.False(await Deliver(id));
        user.EmailConfirmed = true;
        Assert.False(await Deliver(Guid.Empty));
        user.EmailActivationPending = true;
        Assert.False(await Deliver(id));
        user.EmailActivationPending = false;
        Assert.False(await sender.SendNewEnvironmentLoginAsync(user, id, user.Id, address, "", CancellationToken.None));
        Assert.False(await sender.SendNewEnvironmentLoginAsync(user, id, "someone-else", address, "en", CancellationToken.None));
        user.Email = "changed@example.test";
        Assert.False(await Deliver(id));
        user.Email = address;
        Assert.Empty(attempts);

        await Assert.ThrowsAsync<InvalidOperationException>(() => Deliver(id));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Deliver(id));
        Assert.True(await Deliver(id));
        Assert.True(await Deliver(id));
        Assert.True(await Deliver(Guid.NewGuid()));
        Assert.Equal(5, attempts.Count);
        Assert.All(attempts.Take(4), body => Assert.Equal(attempts[0].GetRawText(), body.GetRawText()));
        Assert.Equal($"auth-new-environment:{id:N}", attempts[0].GetProperty("idempotencyKey").GetString());
        Assert.NotEqual(attempts[0].GetProperty("idempotencyKey").GetString(), attempts[4].GetProperty("idempotencyKey").GetString());
        Assert.All(attempts, body =>
        {
            Assert.Equal("new-environment-login-notice", body.GetProperty("templateKey").GetString());
            Assert.Equal("en", body.GetProperty("locale").GetString());
            Assert.Equal(address, body.GetProperty("to").GetString());
            Assert.Empty(body.GetProperty("variables").EnumerateObject());
            Assert.DoesNotContain(user.Id, body.GetRawText());
        });
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }
}
