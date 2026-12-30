# panda-auth-server

**PandaAuth by Panda Labs** · [简体中文](README.zh-CN.md)

**Official page [pandalabs.cc](https://pandalabs.cc/products/panda-auth/)** · Chinese site [pandalabs.cn](https://pandalabs.cn/products/panda-auth/) · [PandaLabs product suite](https://pandalabs.cc/products/)

> The PandaAuth suite is currently in **Community Preview 0.2.0-preview.1** — deployed in production and open to early community users. The stable Community Release 1.0.0 has not shipped yet. Access is by invitation or request.

## Responsibility and boundaries

PandaAuth's IDP core uses a self-owned user and role store, EF Core/PostgreSQL and OpenIddict 7.7.0. Persistence, migrations, login controllers and service tests belong here; cross-process contracts come from sibling [panda-auth-share](https://github.com/PandaLabs2026/panda-auth-share). ASP.NET Core Identity is no longer the runtime user-store authority.

## Current implementation and limitations

- [Protocol registration](src/PandaAuth.Server/Program.cs) enables Authorization Code with PKCE, Client Credentials and refresh tokens, with authorize/token/userinfo/logout/introspect/revoke endpoints configured.
- [Password hashing](src/PandaAuth.Server/Infrastructure/Security/Argon2idPasswordHasher.cs) uses Argon2id. [Rate limiting](src/PandaAuth.Server/Infrastructure/Security/LoginRateLimiter.cs) uses in-memory IP/account fixed windows; login audits are persisted to the database.
- The [live signing-key ring](src/PandaAuth.Server/Infrastructure/Security/SigningKeyRing.cs) refreshes every 60 seconds, prepublishes successors and retains verification keys for the full refresh-token window. Stale snapshots and invalid schedules stop new issuance and fail health checks. Encryption keys remain unchanged. First activation requires the additive migration with old key-management binaries stopped; source integration is separate from production deployment.
- Admin APIs require the dedicated administration scope/audience and trusted human presenter. [Account security versions](src/PandaAuth.Server/Infrastructure/Security/AccountSecurityVersion.cs) are inherited from the verified login and checked against current account state; selected credential/account changes commit their state, revocation and audit together. Cookie stamp validation reads the account on every request.
- A [bulk revocation service](src/PandaAuth.Server/Features/Tokens/TokenRevocationService.cs) is connected through `SessionSecurityService` to password changes, suspension, role changes, MFA reset, external-identity unlink and deletion paths. Standard revocation handles submitted tokens; online token-entry validation makes revocation effective for this service's APIs, but it does not guarantee immediate invalidation of offline access tokens, external-resource-server caches or every Cookie session.
- The [Web DemoClient](samples/PandaAuth.DemoClient) contains login, profile, refresh, single-token revocation and RP logout code. [Tests](tests/PandaAuth.Tests) cover unit behavior, real PostgreSQL/HTTP protocol flows, deterministic security races, failure injection and separate-process transaction/key behavior. They do not constitute complete protocol compliance or production acceptance.

## Prerequisites, build and run entry points

Use the .NET SDK selected by [global.json](global.json) (currently 10.0.112 with latestFeature roll-forward). This repository can be built without the private coordination repository, but the public Share repository must be cloned beside it. Commands below run from this repository root.

```bash
git clone https://github.com/PandaLabs2026/panda-auth-server.git
git clone https://github.com/PandaLabs2026/panda-auth-share.git
cd panda-auth-server
```

Share must be a sibling. Running requires an isolated development PostgreSQL database and suitable privileges; defaults are in [appsettings.Development.json](src/PandaAuth.Server/appsettings.Development.json). Demo credentials are for isolated development only, not production or public delivery records.

```bash
bash scripts/verify-local.sh
```

The local verification entry checks the shared machine-capacity policy, workspace, task temp directory, Server/Share outputs and NuGet/.NET CLI caches before restore, build and test. Without `PANDA_AUTH_TEST_POSTGRES`, database-dependent tests are explicitly skipped; this does not count as database integration acceptance. Container builds must run through the organization execution wrapper so Docker host storage is admitted before Docker starts.

The following existing entry points describe intent and side effects. The startup blockers are fixed, but these commands are still **not an accepted installation sequence** (end-to-end acceptance of the authentication flow is incomplete):

| Command | Purpose and side effects |
| --- | --- |
| `dotnet run --project src/PandaAuth.Server -- --migrate` | One-time migration/seed entry point; mutates the database. Failure does not mean the database was unchanged. Seeding is an **upsert reconciliation**: existing clients are corrected (for example me-web's redirect/post-logout whitelists are replaced wholesale when they differ from configuration), and a client secret is rewritten only when the stored hash no longer validates |
| `dotnet run --project src/PandaAuth.Server -- --migrate-admin-resource-only` | Existing-instance activation migrator using the Migration connection and DB lease. Requires the existing confidential `admin-web`; rejects conflicting grants/resource audiences before DDL. Applies migrations, then transactionally creates the administration scope if absent and adds only its permission to `admin-web`. Preserves accounts, secrets, callbacks, other clients and tokens; does not run general seeding or initialize key management/listeners. This mutating command requires the owning cold-maintenance/backup/restore/authorization workflow; failure after DDL requires forward recovery. |
| `dotnet PandaAuth.Server.dll --migrate-session-mfa-only` | Production one-shot for the reviewed Aliyun Auth writer. Requires the registered migration connection, OID 18748, disabled seeding and the exact predecessor history. Applies only `20261220145911_RecordSessionMfaEvent` under the database lease. Repeated runs and mismatched history fail closed. Production execution requires the separately admitted release path and backup recovery evidence. An uncertain result requires read-only reconciliation. |
| `dotnet run --project src/PandaAuth.Server` | Long-running server, development address http://localhost:9004; schema must already be prepared |
| `dotnet run --project samples/PandaAuth.DemoClient` | Web sample at http://localhost:5201; requires a working IDP, normally run in another terminal |

Protocol paths: `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/logout`, `/connect/introspect`, `/connect/revoke`. OpenIddict supplies discovery/JWKS; health path is `/healthz`. Configured endpoints are not evidence of successful startup or protocol tests.

The [deployment guide](deploy/README.md) records migration rules and current initialization limitations. Production orchestration belongs to the coordination repository; normal startup does not replace one-time migration. Self-service password reset via verification codes and the management API are implemented (see the scope notes above).

The name-only [runtime configuration reference](deploy/.env.example) lists selected Server process environment keys without values. Production orchestration and secret delivery belong to the PandaAuth coordination repository; this reference is not a deployable env file.

## Roadmap and governance

Product roadmap, release gates and community/commercial boundaries remain maintainer-governed until a formal public release. This README documents only the independently reproducible Server build and runtime boundary.

- [Security](SECURITY.md): selected private reporting channel, enablement unverified; no public vulnerability details.
- [Contributing](CONTRIBUTING.md): repository-specific checks and the shared contribution policy.
- [MIT License](LICENSE) for project-owned code/documentation, subject to [license scope](LICENSING.md); third-party terms remain applicable and brand images are excluded.

## Production bridge proxy configuration

Production topology and release commands are maintained in the sibling meta repository's
`deploy/README.md`. The default bridge stack sets both `PANDA_AUTH_TENANT_NETWORK_MODE=bridge`
and `PANDA_AUTH_TRUSTED_PROXY` to the allocation's exact IPv4 network gateway.
Subnet peers and loopback are not trusted in bridge mode. The application's image defaults
are development defaults, not production port assignments.

### CloudConfig 定向身份登记

`PandaAuth.Server --register-cloud-config-only` 复用既有 CloudConfig 登记组件，只登记五个原 scope、专用内省 client，并给已存在的 `FirstPartyClients.CloudConsoleWeb` 增加对应权限。不执行 Schema 迁移或全量 DbSeeder，不创建 Console/Fleet/用户/角色，不启动 Web 或密钥任务。错误参数（包括与 `--migrate` 混用）失败关闭，不落入服务启动。

`PandaAuth.Server --register-cloud-config-console-role-only` 通过同一正式登记门禁和数据库维护锁，只登记固定的 `cloud-admin` 角色。已存在的同名空角色可复用。账号角色授予走现有 PandaAuth 管理 API 的精确 MFA 操作授权与审计。运行命令和账号授予均绑定实际生产批次。

执行条件为已批准的正式镜像、原迁移连接与就绪 Schema，以及一次性受保护配置中显式开启 `Auth:Seed:Enabled`、`Auth:Seed:CloudConfig:Enabled`、`Auth:Seed:CloudConsoleWeb:Enabled`；issuer 必须匹配共享契约，专用 `Auth:Seed:CloudConfig:ClientSecret` 不能为空。本入口拒绝 FleetReadEnabled，避免把本批扩大到 Fleet client。配置及秘密只经服务器受保护材料供应，不在聊天、命令参数或日志中传递；生产授权、备份/恢复、镜像来源及执行入口仍按 [Auth 部署正本](../panda-auth/deploy/README.md)准备具体批次。本命令存在不授予执行权限。

入口持有原数据库租约，拒绝待迁移 Schema；整个登记及 Console 权限追加在一个 Serializable 事务中完成。资源映射、内省 client 类型/权限或专用 secret 漂移即回滚；不静默轮换、不改 Console 原 secret/hash、回调或其它属性，不删原权限或改变其它客户端。重入复用同一身份。成功仅输出 `cloud-config-registration-only-v1` 脱敏结果；失败不回显连接、SQL、secret 或底层异常，不自动重试。关闭 seed 开关、撤销代码或镜像回退都不会撤销已登记权限/token，实际撤销另按精确批次处理。

本入口不注册 API 目标授权、Worker/Helper、mTLS/签名身份，也不证明真实人类登录、配置消费或最终验收；这些仍在原 OrgConfig 首批部署/真实使用批次完成。

## PandaAccount client provisioning

`Auth:SessionState:PublicSso` defaults to `Off`. On the HTTPS internet issuer, `Bamboo` shares a verified browser login between `panda-account-web` and `bamboo-web`. `BambooAndSales` also admits `oasis-shared-web`. Each client must be registered as public and require verified email. Both modes require unified account admission and shared logout. Startup rejects tenant routing, global Account SSO and isolated short entry in these modes.

The [public session policy](src/PandaAuth.Server/Infrastructure/Security/PublicSso.cs) keeps platform and unrelated browser logins separate. It grants no product rights. Stop new entries and revoke affected sessions before withdrawing a client. Keep the revocation store and shared logout through rollback. [Protocol tests](tests/PandaAuth.Tests/PublicSsoProtocolTests.cs) cover both scopes, device selection, reconfiguration and token validation with disposable PostgreSQL.

Run `--register-public-web-client-only` with private configuration under `Auth:PublicWebClientRegistration` and the existing migration identity. The command checks the database name and requires the schema to be current. It creates or matches the client's exact configuration.

- Set `Kind=account-center` for the public Web client and register the exact login and logout callbacks under `https://auth.pandacloud.cc/public/me/`. Set `AllowAccountCenterRegistration=true` at initial provisioning if this client is eligible to offer registration after launch approval. Keep `Auth:PublicRegistration:Enabled` disabled until that approval.
- Set `Kind=account-admin` and `ClientId=panda-account-admin-web` for platform login. The exact callbacks are `https://auth.pandacloud.cc/account-admin/callback/pandaauth` and `https://auth.pandacloud.cc/account-admin/callback/logout/pandaauth`. This client requires PKCE and cannot initiate public registration.

The optional `InlinePublicRoleChangesStayOnAccount` browser test uses the same Account Admin assets and joint profile. Only the isolated test host registers a reviewed role by immutable ID and name. The deployed role list is empty. The workspace setting `IdentityWorkspace:InlineRoles` defaults to false and cannot activate in grant-only modes. The existing hosted role write still requires its operation grant.

The session writer requires the additive `RecordSessionMfaEvent` migration before deployment, including when inline confirmation is disabled. Existing records start without MFA evidence. Do not enable inline writes while older session writers are running. For rollback, disable the workspace path, roll back applications first and retain nullable columns. Do not reuse old event evidence across an older writer deployment. Production migration and activation require separate approval.

For `DualWorkspaceOrdersFollowOriginalBusinessGrant`, use the same isolated setup described below with only `read` for the synthetic operator. In the fresh Account database, seed an open Bamboo plan named `Fixture Read` at version 17. Use `account_billing.subscribe` for `fixture-order-owner` first (order 1) and `fixture-other-owner` second. Both orders must remain active. The browser checks the filtered dashboard across withdrawal and regrant of each workspace. The original `DualAdmission` cases still run without an Account Server.

For the optional `BusinessEditorSavesDraftsWithoutPublishing` browser test, use the PandaAccount joint profile with freshly built Account Admin UI and an isolated loopback Account Server. Apply the Account migrations to a fresh disposable database. Give the synthetic OperatorSubject in PandaAccountBrowserJointTests only `read,edit` in business operations and supply the matching fixture-only `ACCOUNT_TEST_OPERATIONS_TOKEN` and `ACCOUNT_TEST_URL`. Filter to this test. Check that two draft events were audited, that draft-only is absent from the live catalogue and that bamboo plan version 17 remains unpublished and closed for orders.

The optional PandaAccount browser fixture (`-p:PandaAccountBrowserJoint=true`) can also verify two real product status providers. Configure the isolated Account Server to query both providers with their own credentials. Set `ACCOUNT_TEST_STATUS_TOKEN` for the Web BFF and `PANDA_ACCOUNT_TEST_STATUS_CONTROL` to a loopback fixture that accepts `POST /open-bamboo`, `POST /open-drive`, and `POST /stop-drive`. These fixture requests carry the new synthetic account's subject in JSON. Use them to change only the isolated product stores and to stop the isolated Drive service.

## Dedicated machine registration

Run the server with `--register-machine-only` under the deployment's migration identity. Provide the following settings through the deployment's private configuration.

| Key under `Auth:MachineRegistration` | Value |
| --- | --- |
| `Enabled` | Explicitly set to `true` for the one-off invocation. |
| `Issuer`, `Database` | The HTTPS issuer and target database, matching `Auth:Issuer` and `ConnectionStrings:Migration`. |
| `CallerId`, `CallerSecret` | Dedicated confidential client that uses Client Credentials. |
| `ResourceId`, `ResourceSecret` | Separate confidential introspection client. Its ID is also the token's sole audience. |
| `Scope` | A dedicated dotted read scope such as `example.directory.read`. |

The command checks the database schema, takes the migration lease and creates the scope and two clients in one transaction. Repeating an identical registration verifies the existing records and credentials. Conflicting or pre-existing registrations cause the command to fail. After registration, verify token issuance and introspection against the running issuer through the deployment's normal adoption process.

### Hosted operation proof service registration

The public Account team pilot uses the [dedicated redemption contract](https://github.com/PandaLabs2026/panda-auth/blob/44e702c9badc7aa09c42415fe2b4db1c4d328fff/docs/contracts/account-operation-proof.md). Registration, service pairing and pilot opening require separate authorization. The read-only machine command above cannot grant this permission.

An approved maintenance process uses `--register-hosted-operation-service-only` on its own, with the existing migration identity and Production configuration. Set `Auth:Issuer` to the public issuer with its trailing slash. Pair `Profile:HostedSecurityClientId` with `panda-account-web` and `Profile:HostedOperationServiceClientId` with a distinct registered caller. Keep service redemption disabled. Supply only these values under `Auth:HostedOperationRegistration` in the maintenance process.

| Setting | Requirement |
| --- | --- |
| `Enabled` | Explicitly true for this maintenance operation only. |
| `Issuer`, `Database` | Exact public issuer and migration database. |
| `CallerId` | Same service caller as the profile setting. Use the existing machine identifier rules. |
| `CallerSecretFile` | Dedicated absolute Linux file, private to the service account. Supply 32–256 non-whitespace characters, independent of other credentials. Never pass the value in arguments or application configuration. |

The migration lock and one serializable transaction protect the single audience and caller. The token endpoint, client credentials grant and `profile.hosted-operation-proof.redeem` are the only permissions. No introspection identity is created. A repeat checks the registration and secret. Stop on an existing consumer, a partial registration or drift. The command cannot take ownership or rotate secrets.

Remove maintenance configuration before starting a web process. Both `Profile:HostedOperationProofEnabled` and `Profile:HostedOperationServiceProofEnabled` are required for redemption. Only the dedicated loopback TLS site should forward the two exact POST paths for token exchange and redemption. Preserve the `127.0.0.1` host, HTTPS scheme and original loopback peer via the approved proxy. Do not import the routes into public or organization sites. Check the paired issuer, service identity and one-use receipts before enabling the pilot.

Stop new transfers before disabling the service path. Preserve original receipts, consumed proofs and the registration for reconciliation. Registration removal and credential changes require separate authorization.

### Organization provisioning identity boundary

The optional HTTPS-only `POST /internal/v1/provisioning/resolve` route requires separate `ProvisioningDirectory:AccountToken` and `ProvisioningDirectory:OasisToken` service credentials. Leave both unset to disable it. Keep the route on the trusted service network. Account may submit one exact verified email or accountId. Oasis may submit accountId only. The response contains the verified accountId, email and displayName. No credentials, client registrations or role grants are created. An absent public Oasis client fails closed.

Only the current human platform principal for `panda-account-admin-web` can receive `provisioning_mfa=true` from UserInfo. Verification expires after ten minutes. The BFF checks UserInfo per request and Account Server separately checks the provision grant.

### Organization sign-in in memory

Use matching sibling checkouts of Account Web, Account Organization, Account Server (including the Sales proof test fixture), Auth Share, BFF and SDK. Build the Web and Organization frontends first. From this repository run `dotnet test tests/PandaAuth.Tests/PandaAuth.Tests.csproj -p:OrganizationProtocolJoint=true --filter FullyQualifiedName~OrganizationProtocolJointTests` under the normal capacity check. Keep this option separate from the browser and PostgreSQL profiles. Its build outputs use the organization-protocol subdirectory so a composed Oasis build cannot replace the test assembly. Verify the expected test count before reusing a result.

The three TestServer hosts exercise Account email and TOTP login, both confidential clients, PKCE, the personal management link decision, UserInfo, machine session checks and revocation in both directions. The test checks cancellation, an incorrect callback, stale tickets, a pending code at logout and recovery after a lost acknowledgement. When recent MFA has expired, the test checks a refused write, the protected reauthentication form, a fresh password and TOTP challenge, the original return page and a separate confirmed write. It uses an in-memory Auth store, ephemeral keys and a synthetic Registry. It models the two Account routing rewrites, without starting an ingress, a browser or a database service. Recheck the actual ingress, persisted registrations and grants separately.

The personal actions test uses the actual hosted handoff, password, a second TOTP step and the Account Web decision APIs. It covers owner acceptance and refusal, a changed invitation, member departure, a lost write response and lookup by the original version. The two-organization read checks a new owner alongside an existing administrator role. The Sales nomination test uses an independent machine client, Account Server's proof client and Auth's one-time service redemption. A lost decision reply and failed first read require the same operation to be queried again. Re-reading the receipt does not restore management access. Registry persistence and product execution remain separate checks.

### Isolated Console operator checks

The protocol fixture also exercises the existing `cloud-console-web` authorization code flow with a synthetic platform operator. It uses an in-memory registration, email login, TOTP and PKCE. No seed or persisted client registration changes. The fixture checks the difference between requesting a scope and holding its paired role. It verifies that the TOTP proof expires and that removing a role invalidates the previous access token at UserInfo.

`Auth:Organization:ConsoleJoint` is off by default. In that mode, only a Development issuer with the existing Console email login checks can return `organization_scopes` and optional `organization_totp_at` to this client. The assertion is limited to the issued scope and current role intersection. It excludes public, tenant and independent admission. Global administrator and Cloud resource permissions do not grant organization access. Registry must separately check the operator and action.

`Auth:Organization:RegisteredProof` is a separate option, off by default. When enabled it takes precedence over the Development mapping. UserInfo checks the confidential platform Console registration on each request. The `operator_proof_role` and `operator_proof_scope` properties must match the current operator role and issued scope. The client must still have both roles and paired scope permissions. Missing registration evidence yields no organization proof. This option creates no registration or entitlement.

To include the Console application, add the matching `panda-cloud-console` sibling checkout and set both `-p:OrganizationProtocolJoint=true` and `-p:OrganizationConsoleJoint=true` in restore, build and test. Keep the same test filter. The combined profile adds a fourth TestServer application in a separate scenario. Its directory response is synthetic. It checks the actual Console callback, UserInfo, capabilities, the operator sent to Registry and denial on the next request after role removal. No real client, grant, external service, database listener or production key ring is required.

### Organization opening on isolated PostgreSQL

Build the sibling Account Server and Account Admin (including frontend assets) in Debug, then build `tests/PandaAuth.Tests` with both `-p:PandaAccountBrowserJoint=true` and `-p:OrganizationJoint=true`. The latter includes the sibling Oasis Server and its test fixture. Use the normal isolated PandaAuth PostgreSQL test settings, an owner-only absolute `TMPDIR`, `JOINT_PG_BIN` pointing to PostgreSQL 19 binaries, Node with WebSocket support and `PANDA_ACCOUNT_TEST_CHROMIUM`. Run `bash tests/PandaAuth.Tests/Fixtures/PandaAccount/run-organizations.sh` as an unprivileged user.

The test starts private socket-only Account and Oasis clusters, registers synthetic identities in the Auth test boundary and uses a loopback browser gateway for authorization code login and TOTP. It verifies two distinct administrator and tenant mappings, the platform actor and two completed Account operations. The Account and Oasis clients reach three isolated HTTPS listeners through mutual TLS. The fixture requires Caddy, OpenSSL and the sibling Meta private pilot fragment. Each listener has a separate client trust root and server CA. The final loopback bridge verifies canonical Host and forwarding headers before passing the request to the test host. The fixture exercises application enablement failure and reconciliation, and checks that the operator is a tenant administrator only when explicitly selected. This profile never needs production client registrations or service credentials.

### Hosted operation proof service redemption (disabled)

The optional `POST /internal/profile/v1/hosted-operation-proof/redeem` route is separately gated by `Profile:HostedOperationServiceProofEnabled`, the existing `Profile:HostedOperationProofEnabled`, and `Profile:HostedOperationServiceClientId`; defaults remain off. The client ID must differ from `Profile:HostedSecurityClientId`. A dedicated confidential machine client must be registered with only the `profile.hosted-operation-proof.redeem` scope, bound to the `hosted-operation-proof-api` resource. The HTTPS request requires an access token with the exact issuer, client ID, machine subject, sole scope and sole audience; it rejects cookies. The proof itself remains bound to the public subject, live SSO session, original hosted-security client, account security version and operation, and can be consumed only once. The response confirms identity and MFA time, never Account business authorization. Configure and test only with isolated credentials; enabling this route does not change Account Registry's Development-only boundary.
