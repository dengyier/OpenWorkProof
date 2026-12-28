# Short-lived data-use permits / 短时数据使用许可

The local issuer CLI requires a POSIX system. The runner reads signed snapshots. An authorized operator reviews the exact work binding, task purpose, source IDs, model recipients and quota before each issuance. The operator must verify the binding against an independent view of the approved work. Treat every downloaded request as untrusted.

本地签发命令需要 POSIX 系统。业务授权人核对任务、用途、来源、模型接收方和额度，并从可信任务界面独立核对绑定值。请求文件本身没有审批效力。签发机保存私钥，运行方只需固定公钥和快照目录的只读权限。

## Local exercise / 本地练习

Run from the Core root in an isolated directory with installed project dependencies. Replace the example request and ID with an approved request. Keep the private directory outside the snapshots and away from the agent. No network is needed.

下面的示例只创建临时本地授权。实际接入前，使用 Harness 为当前任务导出的申请，替换示例编号并逐项核实。不要将私钥或私有状态目录交给代理或打进交付包。

```sh
export PYTHONPATH="$PWD/src"
D=$(mktemp -d)
mkdir -m 700 "$D/public"
python -m openworkproof.data_use init --key "$D/issuer.key"
# Pin the printed public key in a separate trusted runner configuration.
cat > "$D/request.json" <<'JSON'
{"work":"DL-A123456789BC","binding":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","purpose":"extract","sources":["orders"],"destinations":[],"limit":1}
JSON
python -m openworkproof.data_use issue --key "$D/issuer.key" --directory "$D/public" \
  --request "$D/request.json" --expected-revision 0 --ttl-ms 300000 --confirm
python -m openworkproof.data_use revoke --key "$D/issuer.key" --directory "$D/public" \
  --work DL-A123456789BC --expected-revision 1 --confirm
```

The first grant has revision 1. Revocation creates revision 2. Issuing again requires a fresh decision using the latest revision and creates a different permit. The issuer rejects stale concurrent writes and inconsistent files. Keep the private `<key>.state` directory with its key. Files are replaced atomically on one local filesystem, but publishing the public head and writing the private head are separate steps.

第一次签发为第 1 版，撤销后为第 2 版。重新申请需要审核并以最新版本为依据。保管好私钥和相邻的 `<key>.state`。发布失败时，先暂停下游读取。原快照可能仍然有效，不能宣称已撤权。核对私有记录后，使用 `restore` 及撤销命令同样的参数，将 `--expected-revision` 改成已确认的私有最新版本。它只恢复发布最新记录，不会签发新的许可。私有最新版本仍有效而需要紧急撤销时，可以直接使用 `revoke`，无需先恢复有效授权。

## Boundaries / 边界

- `owp.use/1` carries an opaque 64-character lowercase hex binding computed by the runner. Each signed payload has a 1–900000 ms lifetime. Validity is `issuedAt <= now < expiresAt`. Signed `revoked` documents always deny. Empty destinations mean local processing. `lookup` takes one source, `compare` takes two, both local. `extract` and `draft` permit up to two specific recipients. Lists must be sorted, unique and disjoint.
- `verify` checks signature and shape only. `check_current` reads the latest snapshot. `authorize_tool_call_with_data_use` first applies the existing signed WorkOrder, Grant and human agency checks and can only narrow them. Supply fresh, trusted transaction time and a server-derived expected request for each dispatch.
- 签发端采用本地进程锁和版本检查。运行端须另行持久化最高版本和本版内容，按工作项与许可版本原子预留额度，并在取数、模型发送与交付边界重新核验。仅凭签名不能得知尚未送达的撤权。未送达的撤权、已发出的数据、代理经其他通道执行的动作，都不在这项能力的保证范围内。此模块未自动改变原有调度路径，不能替代真实业务授权服务。
- `python -m pytest -p no:cacheprovider tests/test_data_use.py` runs the isolated contract tests. A local CLI exercise does not demonstrate a production deployment or human acceptance.
