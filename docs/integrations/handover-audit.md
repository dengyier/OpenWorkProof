# Local handover audit / 受控工单交接记录复核

Use the sandbox's original `bundle` JSON object. Pin the authority's raw Ed25519 public key from trusted initialization, the Harness tenant fingerprint and the work ID independently. The verifier is offline and never queries the sender or receiver. It outputs one JSON object without names, business values or operation identifiers.

将 AI-SandBox 的 `audit` 响应中 `bundle` 对象单独保存为 UTF-8 JSON。使用初始化时由管理员独立保管的 `key`，以及可信工作区的租户指纹与工单号。不要从待验文件中取信任凭据。无需启动沙箱或提供数据库、私钥。

```sh
PYTHONPATH=src python -B -m openworkproof.handover_audit "$FILE" \
  --key "$KEY" --tenant "$TENANT" --work "$WORK"
```

`KEY` 为 32 字节原始公钥的无填充 base64url 值，`TENANT` 为 64 位小写十六进制指纹，`WORK` 为 `DL-` 后跟 12 位大写十六进制。程序接口为 `verify_handover(blob, key=..., tenant=..., work=...)`，其中 `blob` 是文件字节。

## How to read the result / 怎样理解结果

| verification | 退出码 | 本地含义 |
| --- | --- | --- |
| VERIFIED | 0 | 本份材料通过签名、范围与事件重放检查。仍需单独看 receipt |
| FAILED | 1 | 文件、签名、受信绑定或事件顺序不符合约定，不采信其中的受理状态 |
| UNKNOWN | 2 | 材料不可读、未提供必要信任参数等，无法核验 |

`receipt` 只描述快照末版记录的本地收件决定。审核人批准并写入受控收件箱为 `accepted`，拒收为 `rejected`，尚未审批或缺乏可采信记录为 `unknown`。若快照时刻已到本版期限，`expired=true`。过期或发生新版本时，`receipt` 回到 `unknown`，`accepted_count` 与 `rejected_count` 保留跨版本事实。未配对的 `fetched` 计入 `pending_fetches`，需要核实中断或在途工作。`discarded_count` 记录读取后未进入准备结果的次数，不能当作没有读过。

单一服务使用自己的密钥签署本地快照。它能证明所给记录的一致性，无法独立确认输入来源、操作者真实身份、当前授权、日志是否完整或最新，也无法确认实际审批意图、收件人已阅读或外部系统执行结果。`human_acceptance_obtained=false` 表示没有据此取得真人验收证据，`external_outcome=unknown` 保留外部结果未知。任何返回值都不会授权执行。

## Replay contract / 复核约定

- 仅收 `{payload, signature}`。对 `payload` 的排序键、无多余空格、非 ASCII 字符直接编码的 UTF-8 JSON 验签。拒绝重复键、额外字段、错误类型和超过 2 MiB 的文件。完整快照须按此限制保存，不能擅自截断或重签。
- 固定 `openworkproof.handover.v1`、用途 `handover.v1`、接收角色 `owner` 和 `openCount`、`nextDue` 两字段。操作号由用途、租户、工单、绑定与版本组成的 JSON 数组计算 SHA-256。签名中的业务绑定由服务声明。验证方未独立重建工单业务内容。
- 事件序号从 1 连续递增，时间非递减且不得晚于 `asOf`。签发最长 24 小时，保留不能延长到期时间。角色名须规范化，忽略大小写后互斥，执行时按原名精确匹配。每个决定提升一版，清空旧版待审状态。只有当前有效版能取数、准备、批准、拒收和查阅。
- 同一版本中，取数成功后可准备一次，只有审核人可以批准或拒收，只有工单负责人在受理后可查阅。并发取数逐条配对。按版本冲突、过期、阶段冲突、来源变化的顺序核对丢弃原因。只有版本仍有效、尚未准备且有在途取数时才能以 `source_changed` 丢弃。确认来源变化后，本版不能再取数、准备、批准或查阅，审核人仍可拒收待审项。核验器检查拒绝记录的角色和阶段，无法独立还原业务表中的真实变化。业务拒绝不会推进授权或受理状态。

Run `PYTHONPATH=src python -B -m pytest -p no:cacheprovider tests/test_handover_audit.py` for isolated signed fixtures, malformed snapshots and CLI behavior. Existing `openworkproof.use_audit` files remain on their own protocol.
