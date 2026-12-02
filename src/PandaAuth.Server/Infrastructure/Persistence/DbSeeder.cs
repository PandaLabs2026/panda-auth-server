using PandaAuth.Server.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PandaAuth.Server.Configuration;
using PandaAuth.Shared;
using PandaAuth.Server.Domain;
using PandaAuth.Server.Features.Profile;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PandaAuth.Server.Infrastructure.Persistence;

/// <summary>幂等种子数据：管理员角色/账号、me-web/admin-web/oasis-web 第一方客户端、可选 fleet/mgmt/demo 客户端。</summary>
public static class DbSeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        var options = services.GetRequiredService<IOptions<AuthOptions>>().Value;
        SeedPermissionPolicy.Validate(options.Seed);
        if (!options.Seed.Enabled)
        {
            return;
        }

        CloudConfigRegistration.Validate(options);
        PandaMadeProductRegistration.Validate(options);

        var roleManager = services.GetRequiredService<RoleService>();
        var userManager = services.GetRequiredService<UserService>();
        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = services.GetRequiredService<IOpenIddictScopeManager>();
        // 密钥改写告警与审计的载体：migrate 上下文两者齐备；测试宿主可能缺 logger（GetService 容忍 null）。
        var logger = services.GetService<ILoggerFactory>()?.CreateLogger("PandaAuth.Server.Infrastructure.Persistence.DbSeeder");
        var db = services.GetService<PandaAuthDbContext>();
        var reconciliation = new SeedPermissionReconciler(applications, options.Seed, db, logger, services.GetService<TimeProvider>() ?? TimeProvider.System);

        await CloudConfigRegistration.ValidateFleetReadClientAsync(applications, options.Seed.CloudConfig);

        if (options.Seed.PandamadeProduct.Enabled)
            await PandaMadeProductRegistration.SeedAsync(services.GetRequiredService<PandaAuthDbContext>(), applications,
                scopes, options.Seed.PandamadeProduct);

        if (options.Seed.CloudConfig.Enabled)
        {
            await CloudConfigRegistration.SeedAsync(applications, scopes, options.Seed.CloudConfig);
        }

        if (!await roleManager.RoleExistsAsync(PandaUser.AdminRole))
        {
            var roleResult = await roleManager.CreateAsync(new PandaRole { Name = PandaUser.AdminRole });
            if (!roleResult.Succeeded)
            {
                throw new InvalidOperationException(
                    $"创建管理员角色失败：{string.Join("; ", roleResult.Errors.Select(e => e.Description))}");
            }
        }

        if (options.Seed.Admin.Password.Length > 0)
        {
            var admin = await userManager.FindByNameAsync(options.Seed.Admin.Email);
            if (admin is null)
            {
                admin = new PandaUser
                {
                    UserName = options.Seed.Admin.Email,
                    Email = options.Seed.Admin.Email,
                    EmailConfirmed = true,
                    RegisterChannel = RegisterChannel.Password,
                };
                await using var creation = await AccountSecurityTransaction.BeginAsync(userManager.Store);
                var userResult = await userManager.CreateAsync(admin, options.Seed.Admin.Password);
                if (!userResult.Succeeded)
                {
                    throw new InvalidOperationException(
                        $"创建管理员账号失败：{string.Join("; ", userResult.Errors.Select(e => e.Description))}");
                }

                userManager.Store.UserProfiles.Add(SelfProfileService.NewNamedProfile(admin.Id, "PandaAdmin", DateTimeOffset.UtcNow));
                await userManager.Store.SaveChangesAsync();
                await userManager.AddToRoleAsync(admin, PandaUser.AdminRole);
                await creation.CommitAsync();
            }
        }

        if (options.Seed.Demo.Enabled)
        {
            await SeedDemoApplicationsAsync(applications, reconciliation, options.Seed.Demo);
        }

        if (options.Seed.Me.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(applications, reconciliation, logger, db, FirstPartyClients.MeWeb, "PandaAuth 账户中心", "Auth:Seed:Me", options.Seed.Me, options.TenantRouting, "me",
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.AdminWeb.Enabled)
        {
            await SeedAdminScopeAsync(scopes);
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.AdminWeb, "PandaAuth 管理后台", "Auth:Seed:AdminWeb", options.Seed.AdminWeb, options.TenantRouting, "admin",
                permissions: [.. FirstPartyWebPermissions(), Permissions.Prefixes.Scope + PandaAuthAdminApi.Scope],
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.ApplicationDelegationWeb.Enabled)
            await SeedApplicationDelegationWebAsync(applications, scopes, reconciliation, logger, db, options);

        // Oasis 不挂在 PandaAuth 租户路由下（独立产品域），不参与租户回调展开；
        // 权限集用裁剪版（无 roles scope、无 Introspection 端点）。
        if (options.Seed.OasisWeb.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.OasisWeb, "Oasis 工作台", "Auth:Seed:OasisWeb", options.Seed.OasisWeb,
                permissions: OasisWebPermissions());
        }

        // Fleet 管理台只部署在 Fleet 控制面（专用 PandaAuth 实例）；回调不参与租户路由展开。
        if (options.Seed.FleetAdminWeb.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.FleetAdminWeb, "Panda Fleet 管理台", "Auth:Seed:FleetAdminWeb", options.Seed.FleetAdminWeb,
                permissions: FleetAdminWebPermissions().Concat(options.Seed.CloudConfig.FleetReadEnabled
                    ? [Permissions.Prefixes.Scope + CloudConfigScopes.Read] : []).ToArray());
        }

        // Panda Fleet Hub 只部署在 Fleet 控制面（专用 PandaAuth 实例）；回调不参与租户路由展开；
        // 权限集用裁剪版（无 roles scope、无 Introspection 端点——纯入口层，不消费角色与内省）。
        if (options.Seed.CloudConsoleWeb.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.CloudConsoleWeb, "Panda Cloud Console", "Auth:Seed:CloudConsoleWeb", options.Seed.CloudConsoleWeb,
                permissions: CloudConsoleWebPermissions(options.Seed.CloudConfig.Enabled));
        }

        // PandaMade 管理台/资源客户端族（ADR-089 收编批）：只部署在 cloud auth 实例；
        // 回调不参与租户路由展开（独立产品域）；授权在 pandamade-server 的 StaffGrants 门禁。
        if (options.Seed.PandamadeAdmin.Enabled || options.Seed.PandamadeApi.Enabled)
        {
            await SeedPandamadeScopeAsync(scopes);
        }

        if (options.Seed.PandamadeAdmin.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.PandamadeAdmin, "PandaMade Admin", "Auth:Seed:PandamadeAdmin", options.Seed.PandamadeAdmin,
                permissions: PandamadeAdminPermissions());
        }

        if (options.Seed.PandamadeApi.Enabled)
        {
            await SeedPandamadeApiApplicationAsync(applications, reconciliation, logger, db, options.Seed.PandamadeApi);
        }

        // Panda Assistant 客户端族（PANDA-INFRA-R1，panda-asst ADR 0095）：默认关闭，
        // 仅 panda-asst 租户实例（t####-auth）显式开启；asst 回调展开按 PandaAssistant 绑定。
        if (options.Seed.AsstWeb.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.AsstWeb, "熊猫助理工作台", "Auth:Seed:AsstWeb", options.Seed.AsstWeb,
                options.TenantRouting, "app", AsstClientPermissions(), TenantProduct.PandaAssistant,
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.AsstAdmin.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.AsstAdmin, "熊猫助理管理后台", "Auth:Seed:AsstAdmin", options.Seed.AsstAdmin,
                options.TenantRouting, "admin", AsstClientPermissions(), TenantProduct.PandaAssistant,
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.AsstMobile.Enabled)
        {
            await SeedAssistantMobileApplicationAsync(
                applications, reconciliation, FirstPartyClients.AsstMobile, "熊猫助理 App（公共客户端 / PKCE）",
                "Auth:Seed:AsstMobile", options.Seed.AsstMobile.RedirectUris, options.Seed.AsstMobile.PostLogoutRedirectUris, AsstClientPermissions());
        }

        if (options.Seed.AsstServer.Enabled)
        {
            await SeedAssistantServerApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.AsstServer, "熊猫助理 API（内省客户端）",
                "Auth:Seed:AsstServer", options.Seed.AsstServer.ClientSecret);
            await SeedAsstEmailScopeAsync(scopes);
        }

        // Pandy 客户端族（meta ADR-092 并存窗口）：asst-* 的双注册目标，形态与 asst 客户端族一致。
        // 默认关闭；由生产切换批次显式开启并经配置复用 asst-* 的密钥，旧客户端族保留作回退锚点。
        // 令牌受众同时含新旧两个内省身份，资源方在内省身份切换前后都能取到身份声明。
        if (options.Seed.PandyWeb.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.PandyWeb, "Pandy 工作台", "Auth:Seed:PandyWeb", options.Seed.PandyWeb,
                options.TenantRouting, "app", PandyClientPermissions(), TenantProduct.PandaAssistant,
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.PandyAdmin.Enabled)
        {
            await SeedFirstPartyWebApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.PandyAdmin, "Pandy 管理后台", "Auth:Seed:PandyAdmin", options.Seed.PandyAdmin,
                options.TenantRouting, "admin", PandyClientPermissions(), TenantProduct.PandaAssistant,
                postLogoutSuffix: "callback/logout/pandaauth");
        }

        if (options.Seed.PandyMobile.Enabled)
        {
            await SeedAssistantMobileApplicationAsync(
                applications, reconciliation, FirstPartyClients.PandyMobile, "Pandy App（公共客户端 / PKCE）",
                "Auth:Seed:PandyMobile", options.Seed.PandyMobile.RedirectUris, options.Seed.PandyMobile.PostLogoutRedirectUris,
                PandyClientPermissions());
        }

        if (options.Seed.PandyServer.Enabled)
        {
            await SeedAssistantServerApplicationAsync(
                applications, reconciliation, logger, db, FirstPartyClients.PandyServer, "Pandy API（内省客户端）",
                "Auth:Seed:PandyServer", options.Seed.PandyServer.ClientSecret);
            await SeedPandyEmailScopeResourceAsync(scopes);
        }

        if (options.Seed.Fleet.Enabled)
        {
            await SeedFleetScopesAsync(scopes);
            await SeedFleetApplicationAsync(applications, reconciliation, logger, db, options.Seed.Fleet);
        }

        if (options.Seed.Mgmt.Enabled)
        {
            await SeedMgmtScopesAsync(scopes);
            await SeedMgmtApplicationAsync(applications, reconciliation, logger, db, options.Seed.Mgmt);
        }

        if (options.Seed.SessionState.Enabled)
        {
            await SeedSessionStateScopeAsync(scopes);
            await SeedSessionStateApplicationsAsync(applications, reconciliation, logger, db, options.Seed.SessionState);
        }
    }

    private static async Task SeedFleetScopesAsync(IOpenIddictScopeManager scopes)
    {
        foreach (var name in PandaAuthScopes.FleetAll)
        {
            if (await scopes.FindByNameAsync(name) is not null) continue;

            await scopes.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = name,
                DisplayName = $"PandaLabs Fleet {name[6..]}",
                Resources = { PandaAuthScopes.FleetApi },
            });
        }
    }

    private static async Task SeedFleetApplicationAsync(IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db, FleetSeedOptions fleet)
    {
        if (string.IsNullOrWhiteSpace(fleet.ClientSecret))
        {
            throw new InvalidOperationException("缺少 Auth:Seed:Fleet:ClientSecret 配置（fleet-api 客户端密钥）。");
        }

        var existing = await applications.FindByClientIdAsync(FirstPartyClients.FleetApi);
        if (existing is null)
        {
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.FleetApi,
                ClientType = ClientTypes.Confidential,
                ClientSecret = fleet.ClientSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaLabs Fleet 控制面 API",
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.Introspection,
                    Permissions.GrantTypes.ClientCredentials,
                },
            };
            foreach (var scope in PandaAuthScopes.FleetAll)
            {
                descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
            }
            await applications.CreateAsync(descriptor);
            return;
        }

        // 存量订正（权限先行，密钥对账仍收尾——descriptor 写回会把读出时的旧哈希原样带回，
        // 顺序颠倒会覆盖新哈希，见 SeedFirstPartyWebApplicationAsync 尾部注释）：
        // 契约新增 scope 时为存量客户端补权限白名单；缺权限时 token 请求直接 invalid_scope
        // （fleet.platform.operate 2026-10-11 由隔离 e2e harness 首跑暴露）。
        await reconciliation.ApplyAsync(existing,
        [
            Permissions.Endpoints.Token,
            Permissions.Endpoints.Introspection,
            Permissions.GrantTypes.ClientCredentials,
            ..PandaAuthScopes.FleetAll.Select(scope => Permissions.Prefixes.Scope + scope),
        ]);

        if (!await applications.ValidateClientSecretAsync(existing, fleet.ClientSecret))
        {
            await WarnSecretRewriteAsync(logger, db, "fleet-api", "Auth:Seed:Fleet");
            await applications.UpdateAsync(existing, fleet.ClientSecret);
        }
    }

    /// <summary>
    /// Management API（M0）：
    /// mgmt.* scope 绑定 panda-mgmt-api 资源；专用机密客户端 mgmt-api 只含管理 scope。
    /// 交互式应用客户端一律不追加管理 scope——Auth0 组织级 M2M 无法访问管理 API 教训的直接落实。
    /// </summary>
    private static async Task SeedMgmtScopesAsync(IOpenIddictScopeManager scopes)
    {
        foreach (var name in new[]
                 {
                     Features.Management.MgmtApiAuthorization.ClientsReadScope,
                     Features.Management.MgmtApiAuthorization.ClientsWriteScope,
                     Features.Management.MgmtApiAuthorization.UsersReadScope,
                 })
        {
            if (await scopes.FindByNameAsync(name) is not null) continue;

            await scopes.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = name,
                DisplayName = $"PandaAuth Management API: {name}",
                Resources = { Features.Management.MgmtApiAuthorization.Audience },
            });
        }
    }

    private static async Task SeedSessionStateScopeAsync(IOpenIddictScopeManager scopes)
    {
        if (await scopes.FindByNameAsync(PandaAuthSessionApi.Scope) is not null) return;

        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaAuthSessionApi.Scope,
            DisplayName = "PandaAuth first-party session revocation",
            Resources = { PandaAuthSessionApi.Audience },
        });
    }

    /// <summary>
    /// pandamade.manage scope 绑定 pandamade-api 资源：与独立实例注册契约
    /// （PandaMadeRegistration.Describe）逐项一致——scope 的 Resources 即令牌受众锚点，
    /// pandamade-server 内省后按 scope + StaffGrants 双门禁放行。
    /// </summary>
    private static async Task SeedPandamadeScopeAsync(IOpenIddictScopeManager scopes)
    {
        if (await scopes.FindByNameAsync(PandaMadeScopes.Manage) is not null) return;

        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = PandaMadeScopes.Manage,
            DisplayName = "Manage PandaMade catalog",
            Resources = { PandaMadeScopes.Api },
        });
    }

    /// <summary>
    /// pandamade-api（资源方机密客户端）：仅内省端点权限，与独立实例注册契约
    /// （PandaMadeRegistration.Describe）一致；pandamade-server 以本凭据做 introspection。
    /// </summary>
    private static async Task SeedPandamadeApiApplicationAsync(IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db, PandamadeApiSeedOptions seed)
    {
        if (string.IsNullOrWhiteSpace(seed.ClientSecret))
        {
            throw new InvalidOperationException("缺少 Auth:Seed:PandamadeApi:ClientSecret 配置（pandamade-api 内省客户端密钥）。");
        }

        var existing = await applications.FindByClientIdAsync(FirstPartyClients.PandamadeApi);
        if (existing is null)
        {
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.PandamadeApi,
                ClientType = ClientTypes.Confidential,
                ClientSecret = seed.ClientSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaMade API introspection",
                Permissions =
                {
                    Permissions.Endpoints.Introspection,
                },
            });
            return;
        }

        await reconciliation.ApplyAsync(existing, [Permissions.Endpoints.Introspection]);
        if (!await applications.ValidateClientSecretAsync(existing, seed.ClientSecret))
        {
            await WarnSecretRewriteAsync(logger, db, "pandamade-api", "Auth:Seed:PandamadeApi");
            await applications.UpdateAsync(existing, seed.ClientSecret);
        }
    }

    private static async Task SeedSessionStateApplicationsAsync(
        IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db, SessionStateSeedOptions options)
    {
        await SeedSessionStateApplicationAsync(applications, reconciliation, logger, db, PandaAuthSessionApi.AdminClientId,
            "PandaAuth Admin session state", options.AdminClientSecret, "Auth:Seed:SessionState:AdminClientSecret");
        await SeedSessionStateApplicationAsync(applications, reconciliation, logger, db, PandaAuthSessionApi.MeClientId,
            "PandaAuth Me session state", options.MeClientSecret, "Auth:Seed:SessionState:MeClientSecret");
    }

    private static async Task SeedSessionStateApplicationAsync(
        IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db,
        string clientId, string displayName, string secret, string configKey)
    {
        if (string.IsNullOrWhiteSpace(secret))
            throw new InvalidOperationException($"缺少 {configKey} 配置（专用会话 API 机密客户端密钥）。");

        var existing = await applications.FindByClientIdAsync(clientId);
        if (existing is null)
        {
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Confidential,
                ClientSecret = secret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = displayName,
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.ClientCredentials,
                    Permissions.Prefixes.Scope + PandaAuthSessionApi.Scope,
                },
            });
            return;
        }

        await reconciliation.ApplyAsync(existing,
        [
            Permissions.Endpoints.Token,
            Permissions.GrantTypes.ClientCredentials,
            Permissions.Prefixes.Scope + PandaAuthSessionApi.Scope,
        ]);
        if (!await applications.ValidateClientSecretAsync(existing, secret))
        {
            await WarnSecretRewriteAsync(logger, db, clientId, configKey);
            await applications.UpdateAsync(existing, secret);
        }
    }

    private static async Task SeedMgmtApplicationAsync(IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db, MgmtSeedOptions mgmt)
    {
        if (string.IsNullOrWhiteSpace(mgmt.ClientSecret))
        {
            throw new InvalidOperationException(
                "Auth:Seed:Mgmt:Enabled=true 但缺少 Auth:Seed:Mgmt:ClientSecret 配置（mgmt-api 机密客户端密钥）。");
        }

        var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.MgmtApi,
                ClientType = ClientTypes.Confidential,
                ClientSecret = mgmt.ClientSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaAuth Management API",
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.Introspection,
                    Permissions.Endpoints.Revocation,
                    Permissions.GrantTypes.ClientCredentials,
                    Permissions.Prefixes.Scope + Features.Management.MgmtApiAuthorization.ClientsReadScope,
                    Permissions.Prefixes.Scope + Features.Management.MgmtApiAuthorization.ClientsWriteScope,
                    Permissions.Prefixes.Scope + Features.Management.MgmtApiAuthorization.UsersReadScope,
                },
            };
        var existing = await applications.FindByClientIdAsync(FirstPartyClients.MgmtApi);
        if (existing is null)
        {
            await applications.CreateAsync(descriptor);
            return;
        }

        await reconciliation.ApplyAsync(existing, descriptor.Permissions);
        if (!await applications.ValidateClientSecretAsync(existing, mgmt.ClientSecret))
        {
            await WarnSecretRewriteAsync(logger, db, "mgmt-api", "Auth:Seed:Mgmt");
            await applications.UpdateAsync(existing, mgmt.ClientSecret);
        }
    }

    /// <summary>demo 三客户端：默认关闭播种；开启后密钥必须经配置注入，源码不内置任何密钥常量。</summary>
    private static async Task SeedDemoApplicationsAsync(IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, DemoSeedOptions demo)
    {
        async Task UpsertAsync(OpenIddictApplicationDescriptor descriptor)
        {
            var existing = await applications.FindByClientIdAsync(descriptor.ClientId!);
            if (existing is null) await applications.CreateAsync(descriptor);
            else await reconciliation.ApplyAsync(existing, descriptor.Permissions);
        }
        if (demo.WebSecret.Length == 0)
        {
            throw new InvalidOperationException(
                "Auth:Seed:Demo:Enabled=true 但缺少 Auth:Seed:Demo:WebSecret 配置（demo-web 机密客户端密钥）。");
        }

        if (demo.ServiceSecret.Length == 0)
        {
            throw new InvalidOperationException(
                "Auth:Seed:Demo:Enabled=true 但缺少 Auth:Seed:Demo:ServiceSecret 配置（demo-service 机密客户端密钥）。");
        }

        // demo-public：公共客户端（模拟移动端/桌面端），授权码 + 强制 PKCE + 刷新令牌。
        {
            await UpsertAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.DemoPublic,
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaAuth Demo（公共客户端 / PKCE）",
                RedirectUris = { new Uri("http://localhost:5201/callback/login/pandaauth") },
                PostLogoutRedirectUris = { new Uri("http://localhost:5201/") },
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.EndSession,
                    Permissions.Endpoints.Revocation,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                    Requirements.Features.ProofKeyForCodeExchange,
                },
            });
        }

        // demo-web：机密客户端（模拟传统 Web 应用后端托管凭证），授权码 + PKCE + 刷新令牌。
        {
            await UpsertAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.DemoWeb,
                ClientType = ClientTypes.Confidential,
                ClientSecret = demo.WebSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaAuth Demo（机密客户端）",
                RedirectUris = { new Uri("http://localhost:5201/callback/login/pandaauth") },
                PostLogoutRedirectUris = { new Uri("http://localhost:5201/") },
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.EndSession,
                    Permissions.Endpoints.Revocation,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                    Requirements.Features.ProofKeyForCodeExchange,
                },
            });
        }

        // demo-service：机密客户端，客户端凭证模式（服务间调用）。
        {
            await UpsertAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = FirstPartyClients.DemoService,
                ClientType = ClientTypes.Confidential,
                ClientSecret = demo.ServiceSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "PandaAuth Demo（服务间调用）",
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.ClientCredentials,
                    Permissions.Prefixes.Scope + "api",
                },
            });
        }
    }

    /// <summary>
    /// 第一方机密 Web 客户端（me-web / admin-web / oasis-web）的 upsert 播种：不存在则按配置创建，
    /// 已存在则按配置订正回调白名单与客户端密钥。共用本方法，行为一致；差异（权限集、租户回调展开）
    /// 经 permissions / tenantRouting 参数表达。
    /// </summary>

    /// <summary>
    /// 密钥对账改写（validate 失败 → UpdateAsync 改回 env 值）的告警与审计：静默改写是高危动作——
    /// 旧密钥（含线上轮换过的）立即失效，依赖它的工作负载即刻登不进来。migrate 日志留 LogWarning
    /// 供运维 grep；admin_audit 落一条痕迹（只记 clientId 与配置键，绝不落密钥值）。
    /// 测试宿主可能未注册 logger/DbContext（GetService 容忍 null）：缺席时降级为无日志无审计。
    /// </summary>
    private static async Task WarnSecretRewriteAsync(ILogger? logger, PandaAuthDbContext? db, string clientId, string configPrefix)
    {
        logger?.LogWarning(
            "种子密钥对账改写了客户端 {ClientId} 的密钥（{ConfigPrefix}:ClientSecret）：旧密钥立即失效，线上轮换过的值将无法登录。",
            clientId, configPrefix);
        if (db is null)
        {
            return;
        }

        db.AdminAuditLogs.Add(new AdminAuditLog
        {
            Action = "seed.client_secret_rewritten",
            TargetType = "client",
            TargetId = clientId,
            ActorUserId = "migrate",
            ActorUserName = "db-seeder",
            Detail = $"{{\"configPrefix\":\"{configPrefix}\",\"effect\":\"previous secret invalidated\"}}",
            CreatedAt = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();
    }

    internal static async Task SeedAdminScopeAsync(IOpenIddictScopeManager scopes)
    {
        var descriptor = new OpenIddictScopeDescriptor
        {
            Name = PandaAuthAdminApi.Scope,
            DisplayName = "PandaAuth administration",
            Resources = { PandaAuthAdminApi.Audience },
        };
        var existing = await scopes.FindByNameAsync(PandaAuthAdminApi.Scope);
        if (existing is null) await scopes.CreateAsync(descriptor);
        else await scopes.UpdateAsync(existing, descriptor);
    }

    private static async Task SeedApplicationDelegationWebAsync(
        IOpenIddictApplicationManager applications,
        IOpenIddictScopeManager scopes,
        SeedPermissionReconciler reconciliation,
        ILogger? logger,
        PandaAuthDbContext? db,
        AuthOptions options)
    {
        const string area = PandaAuthApplicationDelegationApi.BrowserArea;
        const string login = "callback/login/pandaauth";
        const string logout = "callback/logout/pandaauth";
        const string id = FirstPartyClients.ApplicationDelegationWeb;
        var seed = options.Seed.ApplicationDelegationWeb;
        var redirects = ExpandTenantRedirectUris(seed.RedirectUris, options.TenantRouting, area, login);
        var logoutRedirects = ExpandTenantRedirectUris(seed.PostLogoutRedirectUris, options.TenantRouting, area, logout);
        if (string.IsNullOrWhiteSpace(seed.ClientSecret) || redirects.Length == 0 || logoutRedirects.Length == 0
            || redirects.Any(uri => !IsApplicationDelegationCallback(uri, $"/{area}/{login}"))
            || logoutRedirects.Any(uri => !IsApplicationDelegationCallback(uri, $"/{area}/{logout}")))
            throw new InvalidOperationException("Application authorization requires a client secret and its dedicated login and logout callbacks.");

        string[] permissions =
        [
            .. FirstPartyWebPermissions().Where(permission => permission is not
                (Permissions.Scopes.Roles or Permissions.Endpoints.Introspection or Requirements.Features.ProofKeyForCodeExchange)),
            Permissions.Prefixes.Scope + PandaAuthApplicationDelegationApi.Scope,
        ];
        var existingClient = await applications.FindByClientIdAsync(id);
        if (existingClient is not null &&
            (!await applications.HasClientTypeAsync(existingClient, ClientTypes.Confidential)
             || (await applications.GetPermissionsAsync(existingClient)).Except(permissions, StringComparer.Ordinal).Any()))
            throw new InvalidOperationException("The application authorization client has unexpected credentials type or permissions.");

        var existingScope = await scopes.FindByNameAsync(PandaAuthApplicationDelegationApi.Scope);
        if (existingScope is not null && (await scopes.GetResourcesAsync(existingScope)) is not [PandaAuthApplicationDelegationApi.Audience])
            throw new InvalidOperationException("The application authorization scope has an unexpected audience.");

        await SeedFirstPartyWebApplicationAsync(applications, reconciliation, logger, db,
            id, "PandaAuth application authorization", "Auth:Seed:ApplicationDelegationWeb", seed, options.TenantRouting, area,
            permissions: permissions, postLogoutSuffix: logout);
        var application = (await applications.FindByClientIdAsync(id))!;
        if (!await applications.HasRequirementAsync(application, Requirements.Features.ProofKeyForCodeExchange)
            || await applications.GetApplicationTypeAsync(application) != ApplicationTypes.Web)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application);
            descriptor.ApplicationType = ApplicationTypes.Web;
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
            await applications.UpdateAsync(application, descriptor);
        }

        if (existingScope is null)
            await scopes.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = PandaAuthApplicationDelegationApi.Scope,
                DisplayName = "PandaAuth delegated application authorization",
                Resources = { PandaAuthApplicationDelegationApi.Audience },
            });
    }

    private static bool IsApplicationDelegationCallback(string value, string expectedPath)
        => Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.IsWellFormedOriginalString()
           && (uri.Scheme == Uri.UriSchemeHttps || (uri.IsLoopback && uri.Scheme == Uri.UriSchemeHttp))
           && uri.AbsolutePath == expectedPath && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    private static async Task SeedFirstPartyWebApplicationAsync(
        IOpenIddictApplicationManager applications,
        SeedPermissionReconciler reconciliation,
        ILogger? logger,
        PandaAuthDbContext? db,
        string clientId,
        string displayName,
        string configPrefix,
        FirstPartyWebSeedOptions seed,
        TenantRoutingOptions? tenantRouting = null,
        string? callbackArea = null,
        string[]? permissions = null,
        TenantProduct tenantHostProduct = TenantProduct.PandaAuth,
        string postLogoutSuffix = "")
    {
        permissions ??= FirstPartyWebPermissions();
        var redirectUris = ExpandTenantRedirectUris(seed.RedirectUris, tenantRouting, callbackArea, "callback/login/pandaauth", tenantHostProduct);
        // post-logout 回调必须是专用路径：应用根（如 /app/）会被 OpenIddict 客户端拦截做登出回调提取，
        // 无 state 的普通导航被当作回调以 400 拒绝（me-web 2026-10-01 实测教训）。asst 客户端用 callback/logout/pandaauth。
        var postLogoutRedirectUris = ExpandTenantRedirectUris(seed.PostLogoutRedirectUris, tenantRouting, callbackArea, postLogoutSuffix, tenantHostProduct);
        var existing = await applications.FindByClientIdAsync(clientId);
        if (existing is null)
        {
            // 回调白名单经 {configPrefix}:RedirectUris / PostLogoutRedirectUris 配置注入，缺失即失败（第一方必备客户端）。
            if (redirectUris.Length == 0)
            {
                throw new InvalidOperationException($"缺少 {configPrefix}:RedirectUris 配置（{clientId} 为第一方必备客户端）。");
            }

            if (postLogoutRedirectUris.Length == 0)
            {
                throw new InvalidOperationException(
                    $"缺少 {configPrefix}:PostLogoutRedirectUris 配置（{clientId} 为第一方必备客户端）。");
            }

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Confidential,
                ClientSecret = string.IsNullOrWhiteSpace(seed.ClientSecret)
                    ? throw new InvalidOperationException($"缺少 {configPrefix}:ClientSecret 配置。")
                    : seed.ClientSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = displayName,
            };

            foreach (var permission in permissions)
            {
                descriptor.Permissions.Add(permission);
            }

            foreach (var uri in redirectUris)
            {
                descriptor.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }

            foreach (var uri in postLogoutRedirectUris)
            {
                descriptor.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }

            await applications.CreateAsync(descriptor);
            return;
        }

        // 存量订正：白名单替换与密钥对账各自独立判断，两者都不需要做时才提前返回——
        // 旧实现见任一白名单数组为空就 return，会连带跳过密钥对账。
        // 全部经 ApplicationManager API 完成，不直接写 EF。
        // 权限对账（先行）：契约新增 scope 时按本客户端的期望权限集补齐白名单——缺权限时
        // authorize 请求里的该 scope 会被剥掉、令牌永远拿不到它（fleet.platform.operate
        // 2026-10-11 由隔离 e2e harness 首跑暴露）。只对账期望集，oasis-web 等裁剪集不被放大。
        var reconcilePermissions = await reconciliation.ApplyAsync(existing, permissions);
        var replaceRedirectUris = redirectUris.Length > 0;
        var replacePostLogoutRedirectUris = postLogoutRedirectUris.Length > 0;

        // 密钥对账：密钥唯一事实源是服务器 env 文件（{configPrefix}:ClientSecret）。
        // 幂等依据：ValidateClientSecretAsync 命中即说明库内哈希已对应配置密钥，此时不改写；
        // 反证——UpdateAsync(application, secret) 每次都重新加盐哈希，无守卫地调用会让密钥哈希列
        // 每次 migrate 都变化（实证见 tests/PandaAuth.Tests 的密钥对账用例）。
        // 配置密钥缺失（空/空白）时跳过对账且不抛异常：创建路径抛是因为第一方客户端必须有密钥，
        // 而更新路径上贸然抛异常会让「已存在的部署 + 临时未配密钥」的 migrate 直接失败，风险更大。
        var reconcileSecret = !string.IsNullOrWhiteSpace(seed.ClientSecret) &&
            !await applications.ValidateClientSecretAsync(existing, seed.ClientSecret);

        if (!replaceRedirectUris && !replacePostLogoutRedirectUris && !reconcileSecret && !reconcilePermissions)
        {
            return;
        }

        if (replaceRedirectUris || replacePostLogoutRedirectUris)
        {
            var updated = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(updated, existing);

            if (replaceRedirectUris)
            {
                updated.RedirectUris.Clear();
                foreach (var uri in redirectUris)
                {
                    updated.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
                }
            }

            if (replacePostLogoutRedirectUris)
            {
                updated.PostLogoutRedirectUris.Clear();
                foreach (var uri in postLogoutRedirectUris)
                {
                    updated.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
                }
            }

            await applications.PopulateAsync(existing, updated);
        }

        // 密钥改写必须走 UpdateAsync(application, secret)：它才是会重新哈希的那条路径。
        // 不能用 descriptor.ClientSecret + PopulateAsync 写回——实测那是逐字拷贝、不哈希，
        // 结果是明文入库且新旧密钥双双校验失败（等于把客户端登不进来）。
        // 顺序上密钥更新必须排在白名单写回之后：PopulateAsync 写回会把读出时拿到的旧哈希原样写回，
        // 若先改密钥再写回，新哈希会被旧哈希覆盖掉（实测如此）。
        if (reconcileSecret)
        {
            await WarnSecretRewriteAsync(logger, db, clientId, configPrefix);
            await applications.UpdateAsync(existing, seed.ClientSecret);
        }
        else if (replaceRedirectUris || replacePostLogoutRedirectUris || reconcilePermissions)
        {
            await applications.UpdateAsync(existing);
        }
    }

    /// <summary>
    /// me-web / admin-web 的默认权限集：授权码 + PKCE + 刷新令牌，含 roles scope、
    /// Revocation 端点（登出时吊销 IdP 令牌）。PandaAuth 自带面板的工作台门禁依赖 roles。
    /// </summary>
    private static string[] FirstPartyWebPermissions() =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
        Permissions.Scopes.Roles,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    /// <summary>
    /// oasis-web 权限集 = 默认第一方 Web 权限集裁掉两项：
    /// - roles scope 不授——Oasis 明确不请求 roles，授权完全在 Oasis 本地（镜像于 Oasis 侧
    ///   registration 的 scopes 注释，避免将来误请求时悄悄把工作台角色带进 token）；
    /// - Introspection 端点不授——Oasis 不消费内省（token 仅存服务端 cookie）。
    /// Revocation 端点保留：Oasis 登出走 RP-initiated signout + revoke（me-web 模式），
    /// 缺该权限会让登出时的令牌吊销在 IdP 侧被拒，只能靠 best-effort 日志发现。
    /// </summary>
    private static string[] OasisWebPermissions() =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    /// <summary>
    /// asst-web / asst-admin / asst-mobile 权限集 = oasis-web 同款裁剪：
    /// - roles scope 不授——Panda Assistant 授权完全在 asst 本地（Admin:Emails / AccessGrant），不得制造第二套授权来源；
    /// - Introspection 端点不授——内省只属于 asst-server（资源方）。
    /// Revocation 端点保留：BFF 登出走 RP-initiated signout + revoke。
    /// </summary>
    private static string[] AsstClientPermissions() => AssistantClientPermissions(FirstPartyClients.AsstServer);

    /// <summary>
    /// Pandy 客户端族（meta ADR-092 并存窗口）权限集：裁剪同 asst 系，令牌受众同时含新旧两个内省身份——
    /// 资源方从 asst-server 切到 pandy-server 的前后，经 /connect/introspect 都落在令牌 aud 里。
    /// asst 系客户端的权限集不变。
    /// </summary>
    internal static string[] PandyClientPermissions() =>
        AssistantClientPermissions(FirstPartyClients.AsstServer, FirstPartyClients.PandyServer);

    /// <summary>
    /// 熊猫助理客户端族的公共权限集；内省方（资源方客户端）逐个登记为受众。
    /// </summary>
    private static string[] AssistantClientPermissions(params string[] introspectionClients) =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        // 资源方经 /connect/introspect 裁决本族客户端的用户令牌（ADR 0095 exchange）。
        // OpenIddict 只在内省方 ∈ 令牌 aud 时返回敏感应用声明（email/panda:tenant_id），
        // 缺失时内省结果只剩 active/sub——换发端拿不到邮箱，Dual 窗口既不能匹配也不能 JIT，
        // 一律 oidc_subject_not_bound。本族客户端的令牌受众因此必须含每一个内省方。
        .. introspectionClients.SelectMany(client => new[] { Permissions.Prefixes.Audience + client }),
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    /// <summary>
    /// fleet-admin-web 权限集 = 第一方 Web 基础集（含 roles scope 与 Introspection/Revocation 端点）
    /// + fleet.* 委托作用域四项：管理台以 BFF 形态代表操作者调用 Fleet Server，
    /// scope 的 Resources 指向 fleet-api（SeedFleetScopesAsync），token 受众由此落到 fleet-api。
    /// roles 保留：Fleet 操作审计的 actor 断言需要角色声明。
    /// </summary>
    private static string[] FleetAdminWebPermissions() =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
        Permissions.Scopes.Roles,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        ..PandaAuthScopes.FleetAll.Select(scope => Permissions.Prefixes.Scope + scope),
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    /// <summary>
    /// cloud-console-web 权限集 = 第一方 Web 基础集（含 roles、无内省端点）。
    /// Console 入口仍对全部已认证用户开放；roles 仅用于 `/cloud-admin` 的
    /// `cloud-admin` 角色门，授权仍由 PandaAuth 角色管理。
    /// Revocation 保留：登出走 RP-initiated signout + revoke。
    /// </summary>
    private static string[] CloudConsoleWebPermissions(bool configurationEnabled) =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
        Permissions.Scopes.Roles,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        ..(configurationEnabled ? CloudConfigScopes.All.Select(scope => Permissions.Prefixes.Scope + scope) : []),
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    /// <summary>
    /// pandamade-admin 权限集 = 第一方 Web 基础面（授权码 + PKCE + 刷新 + 登出/吊销端点）
    /// 裁掉 Email/Roles scope + pandamade.manage 委托作用域：管理台不消费角色声明，
    /// 授权完全在 pandamade-server 的 StaffGrants 门禁（scope → 资源 → 业务授权三重门）。
    /// 与独立实例注册契约（PandaMadeRegistration.Describe）逐项对齐，防收编后权限面漂移。
    /// </summary>
    private static string[] PandamadeAdminPermissions() =>
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Profile,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
        Permissions.Prefixes.Scope + PandaMadeScopes.Manage,
        Requirements.Features.ProofKeyForCodeExchange,
    ];

    private static string[] ExpandTenantRedirectUris(
        string[] configuredUris,
        TenantRoutingOptions? tenantRouting,
        string? callbackArea,
        string suffix,
        TenantProduct hostProduct = TenantProduct.PandaAuth)
    {
        if (tenantRouting is null || callbackArea is null)
            return configuredUris;

        // 标签双收（meta ADR-092）：每个就绪绑定展开出该产品在并存窗口内被接受的全部主机形态
        // （规范形态在前，其后是熊猫助理的 -pandy），与 TenantRedirectPolicy 的放行口径一致。
        var tenantUris = tenantRouting.Bindings
            .Where(binding => binding.Product == hostProduct && binding.State == TenantRouteState.Ready)
            .SelectMany(binding =>
                TenantCanonicalHost.AcceptedHosts(TenantId.Parse(binding.TenantId), hostProduct, binding.Zone)
                    .Select(host => suffix.Length == 0
                        ? $"https://{host}/{callbackArea}/"
                        : $"https://{host}/{callbackArea}/{suffix}"));

        return configuredUris.Concat(tenantUris).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>
    /// 熊猫助理 App 公共客户端（asst-mobile / 并存窗口内的 pandy-mobile；公共客户端 / PKCE）的 upsert 播种：
    /// 无密钥，仅回调白名单订正；回调为 App Links（https://t####-asst.sNNN.../app/callback/mobile），全部经配置注入。
    /// </summary>
    private static async Task SeedAssistantMobileApplicationAsync(
        IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation,
        string clientId, string displayName, string configPrefix, string[] redirectUris, string[] postLogoutRedirectUris, string[] permissions)
    {
        var existing = await applications.FindByClientIdAsync(clientId);
        if (existing is null)
        {
            if (redirectUris.Length == 0)
            {
                throw new InvalidOperationException($"缺少 {configPrefix}:RedirectUris 配置（{clientId} 为 App Links 公共客户端）。");
            }

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = displayName,
            };
            foreach (var permission in permissions)
            {
                descriptor.Permissions.Add(permission);
            }
            foreach (var uri in redirectUris)
            {
                descriptor.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }
            foreach (var uri in postLogoutRedirectUris)
            {
                descriptor.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }

            await applications.CreateAsync(descriptor);
            return;
        }

        await reconciliation.ApplyAsync(existing, permissions);
        var replaceRedirectUris = redirectUris.Length > 0;
        var replacePostLogout = postLogoutRedirectUris.Length > 0;
        if (!replaceRedirectUris && !replacePostLogout)
            return;

        var updated = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(updated, existing);
        if (replaceRedirectUris)
        {
            updated.RedirectUris.Clear();
            foreach (var uri in redirectUris)
            {
                updated.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }
        }
        if (replacePostLogout)
        {
            updated.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
            {
                updated.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }
        }
        await applications.PopulateAsync(existing, updated);
        await applications.UpdateAsync(existing);
    }

    /// <summary>
    /// email 标准 scope 实体挂 asst-server 受众（ADR 0095）：asst* 客户端请求的都是标准
    /// scope（无 scope 实体），令牌受众只能经 scope Resources 投影（InferResources）——
    /// 缺失时内省方不在令牌 aud，OpenIddict 剔除敏感声明（email/panda:tenant_id），
    /// exchange 拿不到身份断言。幂等；生产行已手工播种（2026-10-25）。
    /// </summary>
    private static async Task SeedAsstEmailScopeAsync(IOpenIddictScopeManager scopes)
    {
        if (await scopes.FindByNameAsync(Scopes.Email) is not null) return;

        await scopes.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = Scopes.Email,
            DisplayName = "Panda Assistant resource audience",
            Resources = { FirstPartyClients.AsstServer },
        });
    }

    /// <summary>
    /// Pandy 并存窗口（meta ADR-092）：pandy-server 是熊猫助理资源方在内省身份切换后的凭据。
    /// 令牌受众经 scope Resources 投影（见上），所以把 pandy-server 加进 email scope 的资源集合，
    /// 该身份经 /connect/introspect 才落在令牌 aud 里、才取得到身份声明。
    /// 幂等：已含则不动。只在显式开启 Auth:Seed:PandyServer 时执行——生效后所有请求 email scope 的
    /// 令牌都会多出这一受众（与 asst-server 今天的情况同类），所以不随默认播种发生。
    /// </summary>
    private static async Task SeedPandyEmailScopeResourceAsync(IOpenIddictScopeManager scopes)
    {
        var email = await scopes.FindByNameAsync(Scopes.Email)
            ?? throw new InvalidOperationException(
                "email scope 不存在：开启 Auth:Seed:PandyServer 前须先有 email scope 实体（由 Auth:Seed:AsstServer 播种）。");
        if ((await scopes.GetResourcesAsync(email)).Contains(FirstPartyClients.PandyServer)) return;

        var descriptor = new OpenIddictScopeDescriptor();
        await scopes.PopulateAsync(descriptor, email);
        descriptor.Resources.Add(FirstPartyClients.PandyServer);
        await scopes.UpdateAsync(email, descriptor);
    }

    /// <summary>
    /// 熊猫助理资源方机密客户端（asst-server / 并存窗口内的 pandy-server）：仅内省端点权限——
    /// 换发端点（panda-asst /auth/oidc/exchange）以本客户端凭据对用户令牌做一次性 introspection；
    /// 无回调、无授权码面。
    /// </summary>
    private static async Task SeedAssistantServerApplicationAsync(
        IOpenIddictApplicationManager applications, SeedPermissionReconciler reconciliation, ILogger? logger, PandaAuthDbContext? db,
        string clientId, string displayName, string configPrefix, string clientSecret)
    {
        if (string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new InvalidOperationException($"缺少 {configPrefix}:ClientSecret 配置（{clientId} 内省客户端密钥）。");
        }

        var existing = await applications.FindByClientIdAsync(clientId);
        if (existing is null)
        {
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Confidential,
                ClientSecret = clientSecret,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = displayName,
                Permissions =
                {
                    Permissions.Endpoints.Introspection,
                },
            });
            return;
        }

        await reconciliation.ApplyAsync(existing, [Permissions.Endpoints.Introspection]);
        if (!await applications.ValidateClientSecretAsync(existing, clientSecret))
        {
            await WarnSecretRewriteAsync(logger, db, clientId, configPrefix);
            await applications.UpdateAsync(existing, clientSecret);
        }
    }
}
