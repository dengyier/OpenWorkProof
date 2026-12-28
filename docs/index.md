---
title: OpenWorkProof documentation
description: "Choose the right verifier for an AI agent evidence bundle, read the result, and decide which approval your team still needs."
---

# How to verify AI agent work with OpenWorkProof

An agent has finished a change. Before approving a release, check which action the team authorized, which records the integration captured and who can accept the result.

**[Run the signed sample locally](https://openworkproof.com/docs/verify-evidence/?utm_source=github_pages&utm_medium=referral&utm_campaign=owp_review_30d&utm_content=docs_home)** · [Source code](https://github.com/dengyier/OpenWorkProof) · [中文核验指南](https://openworkproof.com/zh-cn/docs/verify-evidence/?utm_source=github_pages&utm_medium=referral&utm_campaign=owp_review_30d&utm_content=docs_home_cn)

## Which verifier should I run?

Choose by the format you received. The examples use [OpenWorkProof 1.7.0](https://github.com/dengyier/OpenWorkProof/releases/tag/v1.7.0). For the first row, follow the sample guide to install the package and run the command inside the unzipped directory. For the remaining rows, use an environment with the relevant CLI installed and replace the example path with your bundle directory.

| What you have | Command |
| --- | --- |
| Synthetic Core v0.3 sample from the guide | `python verify_evidence_bundle.py sample-envelope.json` |
| Core Surface Bundle from a delivery workflow | `owp surface-verify /path/to/surface-bundle` |
| Core Acceptance Bundle with a signed decision | `owp acceptance-bundle-verify /path/to/acceptance-bundle` |
| SOC reference output from a Slips alert review | `owp-aisoc verify /path/to/soc-review` |

## Did the receiver accept the handover?

Use the [handover guide](https://github.com/dengyier/OpenWorkProof/blob/main/README.md#verify-a-ticket-handover) to match each local operation to the receiver's signed records. Two receipts for the same operation leave another operation unconfirmed. Check the original operation ID before retrying. A receipt alone cannot establish that a person read or accepted the work.

## What does the result let me conclude?

The synthetic sample produces two results worth reading together.

- **`VERIFIED`** means the supplied evidence passed the fixture's checks. The verifier reads the signed records without rerunning the application tests.
- **`READY_FOR_ACCEPTANCE`** means a reviewer can now decide. The sample contains no human acceptance record.

For a real release, compare the approved target with the proposed action. If the scope only covers editing a preview, ask for separate authorization to publish. Use the [five release review questions](https://openworkproof.com/solutions/evidence-review/?utm_source=github_pages&utm_medium=referral&utm_campaign=owp_review_30d&utm_content=release_review) to identify any missing records.

## Where should I start integrating?

- [Connect an MCP client](https://github.com/dengyier/OpenWorkProof/blob/main/MCP_SERVER.md) to inspect records supplied by your integration.
- [Test experimental Guard](https://github.com/dengyier/OpenWorkProof/blob/main/docs/integrations/agent-guard-onboarding.en.md) for supported text edits in one preview directory. Enable it separately and launch the task with `owp-guard run`.
- [Export a Surface Bundle in GitHub Actions](https://github.com/dengyier/OpenWorkProof/blob/main/examples/github-action/README.md) so another team can verify the artifact locally.
- [Review simulated SOC decisions](https://github.com/dengyier/OpenWorkProof/blob/main/docs/integrations/soc-reference.md). Missing independent trust inputs can leave the result `UNKNOWN`. Obtain them through a separate trusted channel.

## 中文入口

先用[中文接入说明](https://github.com/dengyier/OpenWorkProof/blob/main/README_zh-CN.md)确认手里的证据包类型，再选择对应命令。样例通过核验后，仍需由有权验收的人作出决定。只有预览编辑权限时，发布上线还要另行授权。
