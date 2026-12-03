# t0000 Oasis Admin 旧授权导入

独立获准的交接批次核对冻结快照、排空回执和候选清单的摘要。在所有旧写入已冻结、Oasis Admin 仍处于维护状态的窗口，仅开启 PandaAuth 的 `Auth:TenantApplicationAdmin:MigrationImportEnabled`。保持 `Auth:TenantApplicationAdmin:WritesEnabled` 关闭。两项同时开启时，授权写入返回 `503`。

租户管理员使用当前 PandaAuth 会话和既有操作 MFA。对每条已审阅候选，向既有 `PUT /admin-api/tenant-application-admin/apps/{instanceKey}/accounts/{subject}` 提交以下字段。使用原快照中的操作 ID 和资格标识，首次导入的目标修订为 `0`。

```json
{
  "active": true,
  "expectedRevision": 0,
  "operationId": "<旧授权操作 UUID>",
  "expectedQualificationId": "<冻结快照中的资格 UUID>"
}
```

用端点返回的操作绑定申请单次 MFA 证明。绑定包含原操作 ID 和资格标识。PandaAuth 在写事务前从登记的 Oasis 实时查阅资格，在提交事务内确认账号、当前管理员和修订仍匹配。资格变化返回 `409 qualification_changed`，已有记录冲突也返回 `409`。成功记录同时保存资格、操作 ID、管理员和修订。用相同意图重放只返回已提交回执。

导入结束后按清单核对每项结果，关闭导入开关。常规授权写入、Oasis 管理准入和 Portal 链接按获准切换窗口依次开放。常规写入开放后，PandaAuth 已提交的撤权须在回退开放旧来源前对账回写。 [源快照](https://github.com/PandaLabs2026/panda-oasis-server/pull/138) · [离线对账](https://github.com/PandaLabs2026/panda-auth/pull/481) · [Meta #941](https://github.com/PandaLabs2026/meta/issues/941)
