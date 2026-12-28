# Upgrade OpenWorkProof / 升级 OpenWorkProof

Choose the row that matches how you launch the server. Keep your existing config for rollback. Finish any active task before restarting the client.

| Current setup | Move to 1.7.0 |
| --- | --- |
| MCP client launches `uvx` | In the existing OpenWorkProof server entry, set `command` to `uvx` and `args` to `["--from", "openworkproof==1.7.0", "owp-mcp"]`. Restart that server in the client. |
| A persistent `uv tool` installation | Run `uv tool install 'openworkproof==1.7.0'`. An exact pin also constrains `uv tool upgrade`. Keep the existing executable path and restart the client. |
| pip in a virtual environment | Activate the same environment and run `python -m pip install --upgrade 'openworkproof==1.7.0'`. Restart processes using that environment. |

For a managed project, update its dependency declaration and lock file through the project's review process. Do not replace the client's other server entries. The optional SOC Review Skill has its own version.

## Optional patch updates on launch

For users who want the client to check for newer stable 1.7.x packages, use the following entry in `mcpServers` in place of the exact pin. Only the client owner can enable this. A fresh launch can contact the configured Python package index and install code and dependencies. Startup may take longer or fail offline. Keep an exact version and your reviewed dependency lock for controlled environments.

```json
{
  "openworkproof": {
    "command": "uvx",
    "args": ["--isolated", "--refresh-package", "openworkproof", "--from", "openworkproof>=1.7,<1.8", "owp-mcp"]
  }
}
```

This setting applies on the next process launch. It cannot change a running server or move to 1.8. To stop following patches, restore a reviewed exact pin. [How uv handles tool versions](https://docs.astral.sh/uv/concepts/tools/)

## Verify or roll back

- For a pip installation, run `python -c "from importlib.metadata import version; print(version('openworkproof'))"` in the same environment. For persistent uv tools, check `uv tool list`.
- For a client that launches `uvx`, check its configured version and startup log. Both 1.6.1 and 1.7.0 have 32 MCP tools. A tool count alone cannot identify the installed version.
- Use the [synthetic MCP sample](../../MCP_SERVER.md) after restarting. With 1.7.0 installed in a Python environment, `python -m openworkproof.handover_receipts --help` shows the new receipt checks. Live authorization requires the integrator's trusted authority adapter.
- To roll back, restore your previous version and dependency lock, then restart. A workflow depending on the new checks must pause if they are unavailable. Keep signed history for review.
- For release notices, use **Watch → Custom → Releases** on [GitHub](https://github.com/dengyier/OpenWorkProof) or subscribe to the [release feed](https://github.com/dengyier/OpenWorkProof/releases.atom).

## 中文操作说明

先保留当前配置，等正在执行的任务结束后，再按原安装方式升级。

- 使用 `uvx` 的 MCP 客户端，只替换 OpenWorkProof 这一项。把 `args` 改为 `["--from", "openworkproof==1.7.0", "owp-mcp"]`，然后重启该服务。
- 使用 `uv tool` 安装且锁定了旧版本，运行 `uv tool install 'openworkproof==1.7.0'`，再用 `uv tool list` 确认。只运行 `uv tool upgrade` 会保留原有版本约束。
- 使用 pip 安装，先进入原来的虚拟环境，运行 `python -m pip install --upgrade 'openworkproof==1.7.0'`。如果由项目管理依赖，请同步检查依赖声明和锁文件。
- 想在启动时检查 1.7.x 补丁，可以自选上方 JSON 配置。它会访问配置的软件包源，可能安装新依赖，也可能在离线时启动失败。已运行的进程不会变化。受控环境建议固定审核过的版本和依赖。
- 新旧两版都提供 32 个 MCP 工具。请核对实际版本并跑一次[合成样例](../../MCP_SERVER.md)。回退时恢复原配置和依赖后重启，依赖新版核验的业务要暂停，保留原始签名记录。
- 在仓库的 **Watch → Custom → Releases** 中订阅新版本，或使用[发行订阅源](https://github.com/dengyier/OpenWorkProof/releases.atom)。订阅只提供通知。
