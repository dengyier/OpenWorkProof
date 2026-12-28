# Live delegation check / 执行前核对当前委托

`openworkproof.live_agency` adds an opt-in intersection with a trusted online or on-premises authority. Existing call sites keep their current semantics. No issuer, network transport, durable revision store, business connector or background synchronization is installed by this module.

## C8 的差异

本地历史只有尚在有效期的签名委托。业务端已经撤销，但撤销事件未送达。仅检查本地历史仍可能允许读取。启用新入口后，可信适配器查到撤销即拒绝，无法确认状态也暂缓。原有工作单、授权、人工委托的任何拒绝或输入完整性异常原样保留，拒绝时不会调用适配器。

在服务端保存已核准的租户及当前操作版本。对每个受保护的动作与交付分别执行下列检查。示例变量由接入服务提供，`resolve_current` 需要按下文实现。

```python
from openworkproof.live_agency import authorize_tool_call_with_live_agency

decision = authorize_tool_call_with_live_agency(
    context, history, request, arguments, execution_facts,
    tenant=trusted_tenant, revision=approved_revision,
    phase="dispatch", resolve=resolve_current,
)
```

只有 `decision.allowed is True` 才可执行本次动作。交付前重新取得可信的当前上下文，以 `phase="release"` 再查。读后撤权时丢弃待发结果并保留已读事实。遇到异常即停止。不要将一次许可缓存给下次操作，也不要让自由文本或代理填充适配器的返回值。

## Adapter contract / 适配器责任

- The host provides a trusted callable `LiveAgencyQuery -> LiveAgencyState`. Authenticate the authority, read its committed state for this exact scope, enforce a transport deadline and reject stale replicas. Bind the response to the entire challenge. When an authenticated answer is unavailable, raise an exception.
- 查询含租户、工作单摘要、授权编号、操作者密钥编号、有效委托摘要、签名请求摘要、预期版本、阶段和随机质询。请求摘要绑定工具与参数。适配器负责将这些标识对应到具体业务对象和授权。它须核对真实返回的绑定，不能把旧缓存重新贴上这次的质询。
- 返回 `LiveAgencyState(query, revision, status, observed_at, expires_at)`。两个时间使用带 UTC 时区的 `datetime`。当前版本必须与预期版本相等。仅 `active` 和 `retained` 允许继续。转派保留授权后，旧操作必须按新版本重新核准。撤销返回 `LIVE_AGENCY_REVOKED`，挂起或未知返回 `LIVE_AGENCY_HOLD`，失联返回 `LIVE_AGENCY_UNAVAILABLE`，范围、版本或时间不符分别返回 `LIVE_AGENCY_SCOPE`、`LIVE_AGENCY_REVISION`、`LIVE_AGENCY_WINDOW`。
- 以服务端可信事务 UTC 秒为起点，要求起点 ≤ 源观测时刻 ≤ 返回核验时刻 < 到期时刻，且从起点算不超过 2 秒。跨秒后重查原授权。2 秒是本地保守示例，包含取整误差，超时可能增加正常重试。检查函数不强制终止阻塞中的外部调用，适配器必须设置自身超时。测试时可注入可信 `clock`。

## Limits / 不能据此承诺的范围

本入口没有替调用方持久记录最高可信版本，不能证明源数据库从未回滚。适配器与调度方负责核对版本、处理同版冲突、额度和操作去重。断网后若本机就是唯一授权源，仍可查本机已提交的状态。与实际授权源失联时拒绝新增受限动作，不能靠签名快照确认未送达的撤权。

查询与外部接收之间仍有时间差。需要“撤销先提交则收件箱不得再受理”时，应在同一受控事务里校验版本并写入收件记录。已送出的数据无法召回。用例类别、字段、去向和人工审批须由受控业务路径另行校验。旧的调度函数仍可独立调用，接入者须覆盖所有受保护入口。

Run the local regression cases with `PYTHONPATH=src python -B -m pytest -p no:cacheprovider tests/test_live_agency.py tests/test_agency_policy_v01.py`. They use synthetic authority responses, including a missed revocation, a retained delegation, outages and an expired authorization.
