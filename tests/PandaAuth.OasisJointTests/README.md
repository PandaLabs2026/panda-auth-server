# Auth → Oasis 隔离联通

这是按需运行的跨拥有方测试项目，不加入普通 Server solution，避免常规构建依赖 Oasis 检出。需要同级 `panda-auth-share` 和 `panda-oasis-server`；本轮拥有方验证来源为已合并提交 `2803912869cf45972f7d6c653c36807f74d1fec5`，契约由 Oasis #150 拥有。

准备符合 `PostgresTestBoundary` 的可丢弃 PostgreSQL 端点，设置 `PANDA_AUTH_TEST_POSTGRES`。登记的本机共享开发端点需显式设置 `PANDA_AUTH_TEST_SHARED_POSTGRES=1`，并使用本任务独有、符合该边界命名的 CREATEDB 角色。首次还原依赖后运行：

```bash
dotnet test tests/PandaAuth.OasisJointTests/PandaAuth.OasisJointTests.csproj --no-restore
```

测试复用 Auth 的实际 Program、OpenIddict 和隔离 PostgreSQL 协议夹具；Oasis 使用实际 Program、核验模块与本任务 SQLite 仓储。只用 TestServer 替代套接字传输，不替换签发、introspection 或成员判定。夹具先初始化发现/introspection，再检查客户端在原有三秒预算内的调用、错误组织、实际资料/PNG投影、用户可见性撤销、邮箱未验证、成员撤销及故障后拒绝；不证明冷启动一定能在三秒内成功，也不构成真实用户、生产 TLS 或生产登记验收。

夹具 finally 删除任务数据库、SQLite 和私有凭据目录；调用者完成全部检查后另行核对并删除自己创建的测试角色。未创建容器，不能清理其他会话资源。

## Oasis Admin 准入

`Real_Oasis_session_observes_tenant_grant_revoke_outage_and_new_membership` 启动两端实际 Program。使用同一 Oasis OIDC 会话观察授予、撤权和重入后的准入，通过隔离 PandaAuth 签发机器令牌，并通过密码和 TOTP 申请操作证明。判定服务不可用时，管理 API 返回 503，同一会话在故障前后均可读取预置法人记录，且该记录仍为只读。测试还核对持久化审计。TestServer 保留请求的 HTTPS Host 和回跳地址，套接字与证书由独立环境验收。

联验在隔离库中保持一笔旧授权事务在途，用独立签发的 Console 令牌验证后续写入收到 `503`。等待旧事务提交才读取授权快照，核对工作空间、签发方、主体和资格标识，再通过租户管理员操作写入新来源。新来源撤权后，以已提交操作 ID 将撤权回写旧存储并验证重放及成员重入。演练通过夹具协调事务与回写，生产导入、回退工具和维护窗口独立验收。

使用登记的 Oasis PostgreSQL 开发通道时设置 `OASIS_PG_TESTS=1`，由 Oasis 自建和清理第二个隔离数据库。默认联验使用任务 SQLite。两种模式均需上文的 PandaAuth PostgreSQL。定向运行：

```bash
dotnet test tests/PandaAuth.OasisJointTests/PandaAuth.OasisJointTests.csproj --filter FullyQualifiedName~Real_Oasis_session_observes_tenant_grant_revoke
```

组织选择存储的独立协议用例在普通 `PandaAuth.Tests` 中，过滤 `OrganizationProfileProtocolTests` 运行。它需要同一隔离 PostgreSQL 边界以及当前系统 PATH 上与测试数据库兼容的 `pg_dump` / `pg_restore`；仅备份本用例创建的数据库并恢复至新的任务数据库，验证并发冲突、账号隔离和级联删除，finally 删除恢复库。工具缺失视为未完成，不能使用生产数据库或凭据补验。
