# 本机 Web 登录示例

本目录展示 ASP.NET Core / OpenIddict 客户端的授权码＋PKCE、刷新、撤销和 RP 登出流程。[协议 SDK 与 M2M 示例](../../../panda-auth-sdk/README.md)由同级 SDK 仓维护。

从 Server 仓根运行：

```sh
dotnet run --project samples/PandaAuth.DemoClient
```

启动配置使用 Development 和 `http://localhost:5201/`。通过 `Auth:Issuer` 配置所选真实测试 IDP；不要把客户端机密写入示例。IDP 应预先登记公共客户端 `demo-public`，精确回调为 `http://localhost:5201/callback/login/pandaauth`，登出返回为 `http://localhost:5201/`，并允许所需授权码、PKCE、刷新、撤销、登出及身份 scopes。

示例使用临时 state 签名/加密密钥，不依赖 OpenIddict 数据库存储；重启会使尚未完成的登录 state 失效。HTTP 传输例外仅在 Development 启用，非开发环境仍要求 HTTPS。

access/refresh token 仅保存在 DataProtection 保护的认证票据中；Profile 只显示身份字段和令牌存在与否，不展示令牌值。这个本机单进程示例不代表生产 BFF、持久化凭据、会话治理或多实例部署方案。

## 两个应用各自的 Admin

将同一个示例运行两次，每次为独立的应用 Admin。在 PandaAuth 中先登记 OIDC Web 客户端、scope 和内省资源客户端，再通过「应用」登记应用并绑定对应 Web 客户端和 API 受众。应用启用后可授予角色。

| 值 | Reports | Assets |
| --- | --- | --- |
| 应用标识 | `reports` | `assets` |
| 应用公开源 | `https://localhost:5201/` | `https://localhost:5202/` |
| 登记的应用 Admin 地址 | `https://localhost:5201/admin/` | `https://localhost:5202/admin/` |
| 机密 Web 客户端 | `reports-web` | `assets-web` |
| Web 客户端 scope | `reports.operate` | `assets.operate` |
| API 受众和机密内省客户端 ID | `reports-api` | `assets-api` |
| 登录回调 | `https://localhost:5201/callback/login/pandaauth` | `https://localhost:5202/callback/login/pandaauth` |
| 登出回调 | `https://localhost:5201/` | `https://localhost:5202/` |
| 应用内角色键 | `admin` | `admin` |

让业务 scope 映射到本列 API 受众。Web 客户端允许授权码、PKCE、刷新及该 scope，并请求 `roles`。只给资源客户端分配内省权限，使用独立机密。运行前通过本机开发证书启用 HTTPS，在各进程注入下列环境变量。端口、标识、显示名、客户端和 scope 按表取值。

| 环境变量 | 值 |
| --- | --- |
| `Auth__Issuer` | 启用专属授权页的 PandaAuth 实例地址 |
| `ASPNETCORE_URLS` | 当前应用公开源 |
| `ApplicationAdmin__PublicOrigin` | 当前应用公开源 |
| `ApplicationAdmin__ApplicationKey`、`ApplicationAdmin__DisplayName` | 当前应用的登记标识和名称 |
| `ApplicationAdmin__WebClientId`、`ApplicationAdmin__WebClientSecret` | 当前应用 Web 客户端的 ID 和机密 |
| `ApplicationAdmin__Audience`、`ApplicationAdmin__IntrospectionSecret` | API 受众和资源客户端机密 |
| `ApplicationAdmin__Scope`、`ApplicationAdmin__Role` | 所需业务 scope 和应用内角色键 |

用 `dotnet run --project samples/PandaAuth.DemoClient --no-launch-profile` 分别启动，再访问各自的 `/admin/`。应用 Admin 的「管理应用角色」链接进入 PandaAuth 对应的授权页。示例的管理操作使用本地防伪令牌，服务端拿当前访问令牌逐次调用 `/connect/introspect`，检查 issuer、账号、受众、业务 scope 和完整应用角色。撤销 Reports 授予后，用原 Reports 会话再次提交会被拒绝，Assets 的同名角色仍有效。

可复验的测试需要 Server、Share 和 Admin 的同级检出，并使用仓库测试规则要求的隔离 PostgreSQL。运行 `dotnet test tests/PandaAuth.Tests -p:ApplicationAuthorizationJoint=true --filter FullyQualifiedName~ApplicationAuthorizationJointTests`。该用例启动实际应用、Server 和 Admin BFF 中间件，使用本地 HTTP 测试宿主承载表单、OIDC 和 Cookie 流程。
