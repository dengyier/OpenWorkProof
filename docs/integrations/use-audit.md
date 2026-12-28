# Harness signed snapshot review / 本地数据使用记录复核

From the Core directory, supply the workspace's SHA-256 Ed25519 SPKI fingerprint, the distinct issuer's unpadded base64url public key and the task ID from an independent trusted source. Do not infer trust from the file being checked.

在 Core 根目录运行。工作区指纹、签发方公钥与委托编号需要独立核实。文件来自受保护工作区的 `/usage/audit` 导出。

```sh
PYTHONPATH=src python -m openworkproof.use_audit "$FILE" \
  --fingerprint "$FINGERPRINT" --issuer "$ISSUER" --work "$WORK"
```

Exit 0 confirms the supplied signed local history passed replay. Exit 1 means the file or its history could not be verified. Signals are prompts for human review only. The command takes no action and sends no data.

- 核对两个身份、批次许可、用途与目标类型、有效时间、顺序、版本和按版累计的批次数。拒绝事件可以没有许可。授权记录中的绑定值与导出时不同则保守拒绝，需要补充当时的工作单。停止后不得沿用原版，重新签发时间必须晚于本地停止时间。
- `DATA_USE_*` 统计拒绝，`STOP` 和 `AUTO_STOP` 单独统计。相同版本 60 秒内同一委托三次启动用途不符会提示 `REPEATED_SCOPE_MISMATCH`。没有获准批次或缺少相应交付检查时，提示 `NO_AUTHORIZED_BATCH` 或 `NO_MATCHING_RELEASE`。信号不代表已确认发生入侵。
- 唯一能复核的是所交材料中的本地检查记录。无法独立确认材料是否完整或最新、实际读取内容、外部执行结果、撤权通知是否完整送达或真人是否验收。输出保留 `external_outcome=unknown`。这是供安全运营人员使用的离线复核程序，未运行完整 AI-SOC，也不会执行处置。
