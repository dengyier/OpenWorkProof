# OpenWorkProof Commercial v1.6.2

[Try the browser reviewer](https://huggingface.co/spaces/dengyier/openworkproof) · [Website](https://openworkproof.com/) · [Licensing inquiries](https://openworkproof.com/commercial-licensing/)

This edition pairs the unchanged OpenWorkProof Python release 1.6.1 with a separately licensed, source-available browser reviewer. The v1.6.2 number identifies the commercial edition. The Python package and container retain their existing versions.

## Check a work order

1. Open the Space or open `index.html` in a current browser with Web Crypto Ed25519 support. If needed, serve this directory with `python3 -m http.server 8000 --bind 127.0.0.1` and visit [localhost](http://127.0.0.1:8000/).
2. Inspect the historical synthetic order. The maintainer allowed reads in `src/` and `tests/` and writes in `src/` only.
3. Add `tests/` to the write list. The browser checks the changed copy against the original signature. Expect a mismatch. Restore the signed scope and check that it passes again.
4. Save the current result as a local JSON report. The report is an unsigned observation. The app accepts no uploads and sends no work order data off your device.

The reviewer is deliberately limited to this one public record, its pinned sample key and its canonical payload. It makes no decision about expiry, observed execution, real identities, human acceptance or current permissions. For full verification use the [complete evidence bundle and offline instructions](https://openworkproof.com/docs/verify-evidence/).

### Components

- New browser reviewer · see [usage notice](LICENSE.md). The Python package does not include this module.
- Python sources · `src/openworkproof` (Apache 2.0) and `src/aisoc` (MIT, see Tim Shing’s notice). The release ZIP includes the original Python source distribution, its license files and the browser code.
- `assets/work-order.js` wraps the unchanged decoded `work-order.json` from [the public fixture](https://github.com/dengyier/OpenWorkProof/blob/8a9b2058cd8549b3dc7919519ce4fee8da735f11/tests/evidence-bundles/rich-4196-scope-v03-delivery-package.json). The SHA-256 digest of the decoded file is `5f17f32b6f2206a9655d6f99526c21d001067fdc0099b2cbd120e9798696c4ae`.
- The browser uses the original OWP mark and the Inter font with its accompanying license.

## 中文说明

独立商用版 v1.6.2 包含原版 OpenWorkProof Python 1.6.1 和单独标注使用范围的浏览器验签模块。Python 软件包及容器版本保持不变。[查看新增模块的使用说明](LICENSE.md) · [咨询授权](https://openworkproof.com/zh-cn/commercial-licensing/)

在 Space 切换到中文，或在支持 Ed25519 的浏览器里打开本目录的 `index.html`。原任务单允许读取 `src/` 和 `tests/`，只允许写入 `src/`。尝试添加 `tests/` 写入权限，签名将不匹配。恢复原件后应再次通过。可保存当前检查结果为本地 JSON 报告，报告本身未经签名。

只核验这份历史合成样例的任务单签名，不判断有效期、真实身份、当前权限、实际执行情况或人工验收。完整核验请使用[原始证据包及离线步骤](https://openworkproof.com/zh-cn/docs/verify-evidence/)。
