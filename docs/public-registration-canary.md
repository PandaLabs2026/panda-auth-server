# PandaAccount 公共注册受控灰度

该配置用于同一个 PandaAuth issuer 上的首批 Knowledge 用户。只有公共自助注册创建的账号带有持久化来源。公共账号只允许为 `knowledge-personal-canary` 和 `openid` 发码、换码，历史账号继续使用现有授权策略。关闭注册入口后保留客户端绑定与来源准入。

## 配置

下列值为隔离环境示例。邮件设置复用 Auth 的 Notify mTLS 生产者登记，证书与名单由环境配置提供。

```json
{
  "Auth": {
    "Issuer": "https://auth-rollout.example.test/",
    "PublicRegistrationCanary": {
      "Enabled": false,
      "RequireCohortForSignIn": true,
      "Issuer": "https://auth-rollout.example.test/",
      "ClientId": "knowledge-personal-canary",
      "AllowedEmails": ["approved@example.test"],
      "IpPerMinute": 20,
      "AccountPerMinute": 5
    }
  },
  "Email": {
    "Transport": "Notify",
    "NotifyUrl": "https://notify-rollout.example.test/",
    "NotifyTenantId": "t0000",
    "NotifyProducer": "panda-auth-server",
    "NotifyClientCertificateFile": "/run/pandaauth/notify-client.pfx",
    "NotifyClientCertificatePasswordFile": "/run/pandaauth/notify-client.pass",
    "NotifyServerCaFile": "/run/pandaauth/notify-ca.pem"
  }
}
```

- 使用 Production 配置形状。灰度 issuer 的配置值必须与现有 Auth issuer 完全相同。独立开发回环试点保留原有开关，两种模式不可同时配置。
- `Enabled` 默认关闭。上线前先注册专用 Knowledge OIDC 客户端，审批回调、PKCE、机密凭据和授权范围。登录页仅在该客户端的授权流程提供注册入口。
- 采用精确邮箱名单，规范化后比较，最多 100 个地址。外部名单由授权方保管，代码、Issue 和日志中仅保留合成例子。关停或更换名单通过受控配置重启生效。
- `RequireCohortForSignIn` 默认关闭，供首批名单也限制新客户端登录时单独审批。开启后，指定客户端发码、换码时均要求账号源于公共自助注册、邮箱已验证且当前邮箱在名单内。历史账号继续使用原有客户端，需要扩展首批历史账号准入时另作授权决定。
- 仅关闭 `Enabled` 会关停注册入口。严格名单模式下，保留名单可让已入组账号继续登录，移出名单会停止新的授权和换码，关闭注册且名单为空会拒绝专用客户端的新授权和换码。保持严格模式和客户端绑定，避免关停时放宽准入。现有 Bamboo 会话依赖产品端票据，名单更新需要产品端另行使既有会话失效；首批单活可按已批准的实例切换或重启清除内存票据，并复验受影响用户。
- 注册请求使用独立的 IP 与邮箱固定窗口，每进程上限分别为 20 和 5 次每分钟。IP 拒绝返回 429 和 `Retry-After`，邮箱限流与名单外请求的发信发起响应保持一致。现有登录限流及邮箱验证码的防重放、重发间隔继续生效。涉及多个副本时验收入口汇总限流和可信代理边界。
- 开启前核对现有 Notify HTTPS 地址、mTLS 生产者证书、发件域和实际投递授权。涉及变更共享实例的邮件通道时单独评审兼容与回退。

## 告警与关停

Auth 输出结构化事件，每实例每种事件每分钟最多一条。Cloud Operation 使用既有 Ops 生产者，根据事件与环境去重后递交 Panda Cloud Notify。Auth 事务邮件生产者保持产品权限。

| 事件 ID | 事件 | 运维处置 |
| --- | --- | --- |
| 52201 | 注册 IP 限流 | 核对入口来源和代理边界 |
| 52202 | 注册邮箱限流 | 观察异常重试和名单分发 |
| 52203 | 注册邮件提交失败 | 核对 Notify 就绪、mTLS、投递队列与失败率 |

生产规则发布审批需核对严重度、收件人、告警去重、升级、恢复和告警链路自身的可用性。投递验收以收件成功为准，结合 Notify 投递状态；仅 Auth 提交成功不足以确认送达。

发现公共账号拿到管理授权码、现有管理员被误拒、个人空间隔离失败或邮件链路持续异常时，关闭 `PublicRegistrationCanary.Enabled` 并按既有流程重启。保留 issuer、Knowledge 客户端绑定、来源列和准入代码。复验注册及确认入口 404、存量公共账号登录和四个管理客户端拒绝、历史用户与管理员登录。旧制品须支持来源识别和准入，数据库恢复沿既有审批流程并在独立目标验证。
