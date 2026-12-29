# SecurityEvent / OpenIddict Token 保留策略

本任务默认关闭，不改变已有 `Auth:Audit` 审计日志及账号验证记录的清理任务。

新配置 `Auth:Retention`：

| 字段 | 默认 | 启用时范围 |
|---|---|---|
| Enabled | false | 显式批准后开启 |
| SecurityEventRetentionDays | 90 | 90–3650 |
| TokenRetentionDays | 14 | 14–3650 |

启用时启动后运行一次，此后每轮完成后等待 24 小时；通过 TimeProvider 计算同一轮 UTC 截止时间。每批 500，每类每轮最多处理 5000 条候选。

- SecurityEvent 仅删除 CreatedAt 严格早于截止点的记录。
- Token 必须过期满保留期，且 creation 也足够早；redemption 存在时必须足够早，状态为 redeemed 却缺 redemption 时间则保留。缺 creation/expiration 保留；边界相等保留；未过期的 revoked token 保留，避免破坏重放追踪。
- Token 使用 OpenIddict manager 删除，保留缓存/并发语义；并发变更跳过。其他失败在下一轮重试，不清理 authorization。
- 日志仅记删除/冲突计数与错误类型，不传递异常对象、消息、Token、凭据或记录内容。

清理不可通过代码回退恢复。禁用开关只能停止未来清理；本批没有设置生产开关、执行清理或发布。

`SecurityRetentionTests` 验证关闭、期限、时间边界、重放保留与错误脱敏；`SecurityRetentionPostgresTests` 在专用可丢弃数据库验证真实删除、5000 上限、并发 redemption 和失败重试。真实 PostgreSQL 专项未通过前不合并本组。

## 新环境登录通知的受理前恢复（Account #92，07-16）

[增量迁移](../src/PandaAuth.Server/Migrations/20261229053448_NewEnvironmentNoticeRecovery.cs) 在 AccountEntryTransactions 之后添加待投递表。按现有独立迁移流程备份、核对历史及运行角色授权。启动不建表。应用回退保留新表、事件及 Data Protection 密钥卷，不执行删除表的 Down。

[07-16 已确认口径](https://github.com/PandaLabs2026/panda-account/issues/92#issuecomment-8191803870)由 [Auth 登录入口](../src/PandaAuth.Server/Infrastructure/Security/NewEnvironmentLogin.cs)执行。仅在公众账户完成交互验证时判定。新注册只建立基线。当前登录域缺少有效标记的首次成功登录会提醒，包括首次启用、更换浏览器、清除标记和过期后。密码失败、未完成两步验证、续期和单点复用不触发。平台账户即使进入公众客户端也不参与。

在 `auth.pandacloud.cc` 和 `account.pandacloud.cc` 分域使用 Secure、HttpOnly、SameSite=Lax 的 `__Host-PandaLoginEnvironment-` 随机槽。Data Protection 绑定域、主体和槽名，密文内只有签发时间。逐账户固定 30 天，登录不续期。标记不能用于登录、授权或跳过验证。此判定与事件不采集 IP、原始 UA 或设备指纹。

Auth 为当次交互生成独立 UUID，同一决策一直沿用。仅在本地事务内调用 [StageAsync](../src/PandaAuth.Server/Infrastructure/Messaging/NewEnvironmentNotices.cs)，随安全事件一次提交。签入失败回滚，标记只随成功响应写入。通知请求在事务外发出，恢复只重试通知，不重做登录。相同事件编号不能换主体。无有效已验证邮箱时不投递，日后补验证不补发。

`Auth:NewEnvironmentDetectionEnabled` 和 `Email:NewEnvironmentDeliveryEnabled` 均默认关闭。启用判定必须同时启用投递。仅开投递可排空已有记录。两种运行方式均要求 `Email:NewEnvironmentRecipientsFile` 指向独立私有文件，每行一个精确获准邮箱，启动时读取。禁止复用团队名单。判定、入库和投递均核对名单。新名单生效后，待投项若已失去资格则停止投递。切换到不支持名单的前驱前关闭两项开关，保留未完成记录，恢复后按原号继续。

启用前独立核对公众签发方、既有 Notify 服务身份、私有 HTTPS、客户端证书、服务端 CA、租户、模板、去重期限、积压告警及实投批准。禁止以测试租户或直发替代。处理时沿用原语言及受保护的原邮箱，另核当前状态和邮箱。换邮或失去资格后停止投递。Notify 受理或停止投递后清除受保护地址和语言。受理不代表供应商送达或本人收件。

仅核对待处理数量、最早可领取时间和失败日志，不输出收件人或请求内容。同号重放返回 expired、failed 或 rejected 时停止重试，清除收件信息，记录警告，按 Accepted 和 AvailableAt 均为空的数量核对待复查项，不视为送达。其他未确认受理时保留原事件号，领取租约到期后同库恢复。暂停消费者不会清空积压。恢复前核对密钥、原租户、积压时间与去重范围，超出可核实范围时保持关闭。事件清理会级联移除相应投递记录，须在保留期内处置积压。未另设保留期限。

## 公众团队通知（Account #92，03-C、07-16）

邀请与移交的事件和租约由 Account 维护。Auth 只领取和确认，不补造事件，不写入成员关系，不把通知用于授权。未配置 `TeamNotices` 时不启动消费者。隔离开发继续限定回环、测试租户、独立测试凭据及合成地址。正式候选须先核对 [Auth 收件契约](https://github.com/PandaLabs2026/panda-auth/blob/65d6ed0d76dc1fb1fc1bef0be0c657bade567fca/docs/contracts/public-account-onboarding.md#L115-L135)与 [Account 独立站点](https://github.com/PandaLabs2026/panda-account/pull/343)。

- 仅在公众签发方 Production 且已获准的组合设置 `TeamNotices:PublicPilot=true`。`Url` 为该节下的专用 127.0.0.1 HTTPS 源。`ServerCaFile` 和 `TokenFile` 分别指定取件私有 CA 和专用凭据。邮件沿用 `Email` 下的 Notify 租户、HTTPS 源、生产者客户端证书和独立 CA。禁用测试令牌及邮件直发。检查容器内证书链、名称、有效期、生产者和租户登记。
- `TeamNotices:RecipientsFile` 的每行按制表符分隔。邀请为 `invite`、准确的目标邮箱，移交为 `subject`、稳定主体、当前已验证主邮箱。逐项精确匹配，邀请不要求注册。取件凭据、名单、客户端证书与口令均使用 Linux 私有文件的绝对路径，不接受软链接。配置预检与启动校验共用同一入口。名单启动时载入，变更须重新审批并重载。禁止提交或记录文件内容。
- 未授权或主邮箱不再匹配时不发、不确认。失败项由 Account 在租约期满后重新提供，重复受理始终使用原编号。Notify 的未知结果由投递方核对，禁止另发。值班人员应核对 Account 待发项、Auth 消费失败和终态重放警告、Notify 已受理项与实际收件。暂停时先停 Auth 消费者，保留两端记录。恢复前核对原租户、模板、语言、名单、积压时间、去重保留范围与本次批准。生产动作和真实投递另批。
