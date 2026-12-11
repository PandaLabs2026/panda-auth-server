# PandaAuth.Server 部署与开发说明

生产编排不属于本公开产品仓；本目录只保存 Server 专属脚本和迁移说明。生产发布、反向代理和宿主机探活由各自的运维流程另行提供，不能从本文件推断社区用户拥有生产权限。

## Account 身份工作区

`platform-hosted-security` 镜像包含独立进程 `dotnet /app/identity-workspace/PandaAuth.IdentityWorkspace.dll`。它由新增的受保护回环运行配置启用。PandaAuth Server 的默认入口继续运行签发方。

精确路由是 `/admin/identity/challenge`、`/admin/identity/callback/login/pandaauth`、`/admin/identity/healthz` 和 `/admin/api/identity/{section}`。其余 `/admin/identity` 页面由 Account Admin 提供。工作区使用独立密钥目录和会话 Cookie，经回环读取 Account 外壳会话，并使用 `admin-web` 取得自己的管理授权。服务端响应受 PandaAuth 既有管理资源权限约束。

当前接入范围是用户、角色、客户端和管理审计的只读列表。身份管理凭据按配置拥有方流程交付。发布前需独立批准精确回调、回源和运行配置，并联调账号匹配、角色边界、会话撤回及回退。敏感写入和退役各按统一账户中心验收条件办理。

工作区在私有回环接收 `POST /internal/identity/shell-revocations/{instance}`。端点要求现有外壳专用凭据，不能通过浏览器访问。处理时清除同一次外壳登录关联的工作区票据和挂起的角色确认，拒绝重新存入已撤销外壳的票据。Account 持久化待确认记录并负责重试；签发方共享退出继续由现有 `/connect/logout` 处理。

敏感操作的候选交接从回环端点 `POST /admin-api/hosted-actions` 发起。它要求现有管理授权和专用 `IdentityWorkspace:ActionChannelSecret`，封存动作、目标、角色集合、操作者、签发方会话、Account 外壳会话及回程状态。签发方在 `/account/security/admin-action` 显示封存的动作与目标，从同一登录会话复核 MFA 并记录审计。浏览器回程只携带回程状态和一次性确认编号，管理授权由同一身份与外壳会话经回环接口领取。

在签发方和工作区均供应专用凭据后，候选工作区提供 `/admin/api/identity/actions/csrf`、`/admin/api/identity/actions/user-roles`、`/admin/api/identity/actions/client-secret` 和 `/admin/api/identity/actions/complete`。写入请求检查精确 Origin 和防伪令牌。工作区收到授权后重查外壳会话，并通过 PandaAuth 既有角色接口提交确认过的角色集合。浏览器获得完成状态与确认审计引用。挂起的确认最多保存五分钟，工作区重启后需重新发起。

客户端密钥轮换在需授权的回环端点 `/admin-api/hosted-actions/rotate` 执行。轮换复用已有的保留客户端限制、哈希更新、令牌撤销和审计。当前事务只保存加密的短时领取记录，Account 工作区收到 PandaAuth 领取地址。操作人回到原签发方登录会话后可领取一次，未领取的记录在两分钟后失效。

> MVC 注册、迁移时 OpenIddict Core 注册、Seed.Enabled 语义和首次签名密钥装配已在一次性 PostgreSQL 18 实例上验证：空库迁移、运行账号启动、健康检查和登录视图均可复现。**注意**：下面「数据库与权限」一节里 `signing_keys` 的权限收紧，要在**已迁移的库**上重跑一次本脚本才生效。

## 数据库与权限

运行依赖 PostgreSQL，开发配置见 [appsettings.Development.json](../src/PandaAuth.Server/appsettings.Development.json)，使用独立开发库。不要让开发配置指向生产，也不要将演示凭据用于生产。

[setup-databases.sh](setup-databases.sh)面向 PostgreSQL 18，由管理员执行。脚本创建独立 `panda_auth`（运行）与 `panda_auth_migrator`（迁移）角色；数据库由 migrator 所有，运行角色只有 DML 权限。通过 `\password` 交互设置密码，并为本机回环连接增加 SCRAM 规则。服务器密钥文件保存 `DB_PASSWORD`、`DB_MIGRATOR_PASSWORD` 等值；不要将它们提交到仓库。

默认连接宿主机 Unix socket；Docker PostgreSQL 部署可显式设置 `PANDA_AUTH_PGHOST=127.0.0.1`、`PANDA_AUTH_PGPORT=5432` 和宿主机可见的 `PANDA_AUTH_HBA_FILE`。若数据库容器通过 Docker 网桥接收宿主机转发连接，再将该宿主机网桥 `/32` 加入 `PANDA_AUTH_HBA_HOSTS`；该变量默认仅允许 `127.0.0.1/32 ::1/128`，脚本始终保留公网拒绝规则。

脚本不绑定具体账号与个人路径，默认规则（均可覆盖）见脚本头注释：运行账号默认取 `SUDO_USER`（`PANDA_AUTH_RUN_USER` 可覆盖），密钥文件默认取该账号家目录下的 `.config/panda-auth/panda-auth.env`（`PANDA_AUTH_SECRET_FILE` 可覆盖），并要求该文件属于该账号且权限为 0600。

运行角色对 `signing_keys` 只有 `SELECT/INSERT/UPDATE`，**无 `DELETE`**：代码（`Infrastructure/Security/SigningKeyStore.cs`）只新增密钥、把超期密钥置 `Retired`，从无删除路径，收紧后可消除「运行账号被攻陷即抹除密钥历史」的破坏面。

⚠️ **首次装机要跑两次本脚本**，顺序是：跑本脚本（建角色/库）→ 跑一次性迁移（建表）→ **再跑一次本脚本**（收紧 `signing_keys` 的 `DELETE`）。原因：`ALTER DEFAULT PRIVILEGES` 只作用于此后新建的表，而首次装机时 `signing_keys` 还不存在，第一次运行时 `REVOKE` 是空操作。脚本在这种状态下不会静默通过——结束时会在 stderr 明确打印「未完成：signing_keys 尚不存在…迁移完成后请重跑本脚本」；表存在且权限已收紧时打印「已收紧并自检通过」。脚本内的权限自检（`has_table_privilege`）属**纵深防御**：`REVOKE` 先于自检执行，正常运行中自检预期通过；若 `DELETE` 仍残留（例如授权来自 `PUBLIC` 等非直接路径，`REVOKE … FROM panda_auth` 覆盖不到），自检会以非零退出。已迁移的库重跑一次即生效。

`signing_keys` 若被重建（例如迁移中 drop/create）同样会重新带上 `DELETE`（默认权限所致），需再重跑本脚本；本脚本幂等，可反复执行。

## 登录审计日志保留

每次登录尝试（含失败）都会同步写一行 `login_logs`，该表无分区，因此有明确的保留口径：

- 保留期由 `Auth:Audit:RetentionDays` 配置，默认 **90 天**（部署环境可用环境变量 `Auth__Audit__RetentionDays` 覆盖）；
- 清理由常驻服务内的后台任务执行（`Infrastructure/Security/LoginLogRetentionService.cs`）：进程启动后立即清理一次，此后每 24 小时一次，删除 `CreatedAt` 早于「当前时间 − 保留天数」的记录，每批 500 行，避免长事务与长时间持锁；
- 启动时会打印一条 info 日志说明该口径（保留天数、周期、批大小）；单次失败只记录错误并在下一周期重试，不会让清理任务退出；
- `RetentionDays ≤ 0` 视为误配：任务拒绝执行并打印 warning（避免把「删光全部审计」当成合法配置）。

查询当前保留口径：在你的编排工具里查看 Server 日志并检索「登录审计日志保留策略」。

## 迁移与启动

`dotnet run --project src/PandaAuth.Server -- --migrate` 是本仓根目录的一次性入口，使用 `ConnectionStrings:Migration` 执行 EF 迁移并调用 OpenIddict 种子逻辑；常驻服务仅使用 `ConnectionStrings:Default`。`Auth:Seed:Enabled=false` 会跳过全部种子数据。创建 `me-web` 时必须注入 `Auth:Seed:Me:ClientSecret`，并同时注入 `Auth:Seed:Me:RedirectUris__0/__1` 与 `Auth:Seed:Me:PostLogoutRedirectUris__0/__1`——回调/登出白名单已改为**配置注入**，Seeder 会按这些值 **upsert 订正存量客户端**（不再「只插不改」）。Demo 三客户端只在 `Auth:Seed:Demo:Enabled=true` 时播种，**默认 `false`**。

常驻命令 `dotnet run --project src/PandaAuth.Server` 仅使用 `ConnectionStrings:Default` 并在启动前读取密钥表。Development 可执行种子逻辑，不自动迁移；`Auth:Seed:Enabled=false` 会跳过整个 Seeder。不得把新数据库直接正常启动当成初始化流程。

若以容器编排运行 Server：一次性迁移等价于**用同一镜像执行一次 `--migrate`**（例如 `docker compose --profile migrate run --rm <server-migrate 服务>`，具体项目名与服务名由你的编排定义），通过环境变量提供 `ConnectionStrings:Migration` 与全部种子配置。结构变化前先 `pg_dump -Fc` 备份，并在临时 postgres:18 容器验证可恢复，不得覆盖既有数据库。通过一次性迁移账号执行结构变化，不依赖常驻服务启动迁移，不为运行角色扩大 DDL 权限。

## TOTP 换绑迁移（AllowTotpRotation）

`20261031111911_AllowTotpRotation` 将原来每个用户仅一条未撤销 TOTP 的
唯一索引替换为两条过滤唯一索引：最多一个已确认因子和一个待确认因子。
迁移不删除/重写因子、密钥或恢复码；历史迁移保持不变。
对应服务实现先验证新验证码，在同一事务中撤旧、确认新因子并更新遗留账户标记；
注册、确认、验证与管理员重置的因子枚举按用户行锁串行化。
外部读者在提交前仍看到旧已确认因子，
失败会回滚整次替换，恢复码保持原策略。

激活必须遵循上节的一次性 migrator、维护窗口、专属备份及隔离恢复验证：
停止旧 Server 写入后执行迁移，再启动对应新制品，不能滚动混跑旧换绑逻辑。
本说明及源码合并不构成执行生产迁移或部署的授权。

镜像回退不会回滚数据库。旧唯一索引不能容纳正在换绑的 confirmed/pending 对；
存在这种数据时 EF `Down` 会失败并整体回滚，不会为了降级自动撤销或删除因子。
优先采用前向修复；如需库结构降级，必须在独立维护流程中先核实已无双行过渡状态，
保留恢复材料并重新验证旧制品兼容性，不得直接删数据以通过唯一约束。

隔离回归：`dotnet test tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-restore --filter FullyQualifiedName~TotpRotationPostgresTests`。
须使用测试夹具允许的可丢弃 PostgreSQL；未提供 `PANDA_AUTH_TEST_POSTGRES` 的跳过不是通过。

## 开发构建与验证

按本仓 global.json 准备 .NET SDK，Share 必须同级克隆。以下从本仓根目录执行：

```bash
dotnet build PandaAuth.Server.slnx
dotnet test tests/PandaAuth.Tests/PandaAuth.Tests.csproj
```

EF 工具版本在 [.config/dotnet-tools.json](../.config/dotnet-tools.json)。需要开发新迁移时先 `dotnet tool restore`，再使用本仓的设计时工厂；新增迁移属于服务开发任务，不是本文档治理的验证步骤。

开发服务入口为 http://localhost:9004，DemoClient 为 http://localhost:5201。端到端验证（完成登录之后的 userinfo / 刷新 / 登出）需要单独完成。

## 镜像

Server 的 Dockerfile 需要工作区根上下文，以包含同级 Share；本文件不提供生产镜像发布入口。镜像、数据库、反向代理与探活属于各部署方运维范围，不通过手工 push 或 scp 交付；社区用户只应使用本仓的本地构建和隔离数据库步骤。

### 首激活与本次 TOTP 迁移的兼容边界

`--migrate-admin-resource-only` 先在现有数据库租约和停写维护前提下核对迁移历史前缀与已审核待执行迁移，再捕获受保护状态。当前允许签名生命周期、空 WebAuthn 表退役及 TOTP 双槽索引迁移。未知/缺口历史、未审核的新迁移，以及退役 WebAuthn 表中存在任意行（含已撤销凭据），均在 DDL 前拒绝；不得删凭据来通过门禁。空表退役只排除该空表，历史比较只排除本次确认新增的迁移记录；已有历史与其余受保护数据仍逐表校验，迁移后要求完整目标历史。契约由 PandaAuth 协调仓 `docs/contracts/auth-r1-operational-readiness.md` 拥有。

真实恢复回归 `ResourceMigration_PgDumpRestorePreservesStateAndAdmission` 在显式隔离 PG 测试实例上需要同主版本 `pg_dump`/`pg_restore` 工具。测试使用私有任务目录、仅合成数据库，通过真实备份/恢复比较受保护状态，并分别验证空表升级与非空表 DDL 前拒绝；不构成生产恢复验收。普通镜像回退不回滚数据库，首激活不兼容实例须保持维护并另审数据迁移方案。
