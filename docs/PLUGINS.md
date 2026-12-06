# Secfoo Agent Platform Plugins

Secfoo exposes one local-first stdio MCP server (`secfoo mcp serve`) and generates per-platform skill bundles from `src/secfoo/skills/definitions/*.md` via `scripts/build_plugins.py`.

## Supported Platforms

| Platform | Bundle Path | Transport |
|---|---|---|
| Claude Code & Desktop | `plugins/secfoo/` | `secfoo mcp serve` (`.mcpb` supported) |
| Cursor | `plugins/cursor-secfoo/` | `secfoo mcp serve` + deeplink |
| VS Code & GitHub Copilot | `plugins/vscode-secfoo/` | `mcp.json` (`stdio`) |
| Gemini CLI | `plugins/gemini-secfoo/` | `gemini-extension.json` (`stdio`) |
| OpenAI Codex | `plugins/codex-secfoo/` | `config.toml` (`stdio`) |
| Windsurf | `plugins/windsurf-secfoo/` | `mcp_config.json` (`stdio`) |
| Zed | `plugins/zed-secfoo/` | `extension.toml` (`context_servers.secfoo`) |
| JetBrains AI Assistant | `plugins/jetbrains-secfoo/` | `mcp.json` (`stdio`) |
| MCP Registry | `server.json` | Registry metadata |

All plugins work locally with zero keys. Setting `SECFOO_CLOUD_API_KEY` (or `secfoo cloud login` with an `sfc_ingest_*` key) adds optional portal sync.
