# Independent receiving records / 工单交接的独立接收记录

Verify one operation at a time. Pin the local authority and receiving authority separately. The sender signs its local history. The receiver signs each of its own committed business decisions. The verifier has no signing key, network dependency, automatic retry or authority to dispatch data.

## 输入与使用

本地材料为 [工单交接原始签名包](handover-audit.md)。另从可信配置固定接收方公钥，与本机公钥必须不同，两者均为 32 字节 Ed25519 原始公钥的无填充 base64url。请独立确认两套密钥的保管方与授权范围。仅有不同公钥不能证明两个组织实际独立。

核对一笔操作时，提供该笔可获得的全部原始回执，包括旧回执和更正记录。重复 `--receipt` 可以输入多份。不要把其他操作的回执混入本笔。

```sh
PYTHONPATH=src python -B -m openworkproof.handover_receipts "$LOCAL_BUNDLE" \
  --key="$SENDER_PUBLIC_KEY" --tenant "$TENANT" --work "$WORK" \
  --receiver-key="$RECEIVER_PUBLIC_KEY" --receipt "$FIRST" --receipt "$CORRECTION"
```

默认核对本机快照最后一版。附加 `--revision 1` 可回看第 1 版历史，不能据此恢复当前授权。命令只输出一份 JSON，退出码 0 表示接收方已确认，1 表示冲突，2 表示无法确认。服务端可以直接调用函数。

```python
from openworkproof.handover_receipts import reconcile_handover_receipts

report = reconcile_handover_receipts(
    local_bundle_bytes, key=sender_key, tenant=tenant, work=work,
    receiver_key=receiver_key, receipts=receipt_bytes_list,
)
```

`receipts=None` 表示回执源不可用。`[]` 表示本次查询未找到对应记录。两种情况均保留未知。每笔最多 512 份，每份最多 4096 字节。无效签名、不受信任的公钥、缺少本地发出依据、未找到更正所引用的旧记录，都不能得到确认。输入越限时请求分层核对，禁止截断历史后将片段视为全部证据。

## 接收方签发

`sign_receiver_record(record, private_key)` 是供接收端使用的序列化与签名工具，返回 UTF-8 JSON 字节。接收方从自己的已提交事务读取以下事实。用户请求、模型回复、发出端日志都没有替接收方填报决定的效力。

| 字段 | 约定 |
| --- | --- |
| schema | openworkproof.handover-receipt.v1 |
| id、seq | 每笔接收记录具有独立的 64 位小写十六进制编号和正整数序号。重发同一记录须保留原编号、序号及内容 |
| tenant、work、binding、purpose、revision | 租户、工单、任务绑定、业务用途和操作版本，逐项比对本机已验签的范围 |
| operation | 协议规定的操作号，按用途、租户、工单、绑定和版本计算 |
| recipient | 用 `recipient_fingerprint(tenant, account)` 生成。输入账户须来自接收方确认的实际受理账号。该摘要仍可关联，不能视为匿名化数据 |
| decision、at | accepted 或 rejected，接收方决定的 UTC 毫秒时刻。早于本地首次查看事件视为时间冲突，两端需核实钟差 |
| supersedes | 首条记录使用 null。更正必须引用同一操作里更早的一条有效决定，原记录须留存 |

接收方对字段完整、无额外字段的 payload 使用排序键、无多余空格和 UTF-8 编码的 JSON 签名。信封仅含 payload、signature，签名采用无填充 base64url。接收方授权配置、私钥保管与记录留存由接入方负责。

## 结论与处置

- `verification` 反映本机签名与事件顺序，`receiver_verification` 反映接收端记录验签。两者均验签通过后仍需查看 `external_outcome`。本地必须已有对应的 accepted 与 viewed。单独批准、入口自报或工作区显示“已发出”均不足以确认。
- `accepted` 只表示所给记录中存在唯一匹配且有效的接收决定。相同记录重复上传按一次计。资料乱序时按已签序号重放。更正引用唯一有效前件并保留原决定，不能用一条无关联的新肯定记录覆盖拒收。
- `conflict` 包括范围错绑、接收方拒收、多个独立受理、编号或更正链冲突。保留操作号与历史，停止这笔操作的盲目重试，交由业务负责人核实。其他委托按自身证据判断。
- `unknown` 表示证据不足或无法验证。检查 reason、固定公钥、接收方记录与完整性。按原操作号补查，切勿因未知自动重发。AI-SOC 应直接消费可信进程调用的结果，不能信任传入的同形自报字典。
- 核验范围仅限已提交给本函数的材料。它无法发现被隐去的决定，也没有维护跨批次持久水位、证明回执源最新状态或阻止外部重复执行。需要持续校验的接入方须保存完整历史与来源进度，同步更正。多次查看共享同一操作号，确认以操作为单位，不能推定哪次查看送达、用户已读、真人验收或其他外部结果。

本机隔离测试可运行 `PYTHONPATH=src python -B -m pytest -p no:cacheprovider tests/test_handover_audit.py tests/test_handover_attempts.py tests/test_handover_receipts.py`。
