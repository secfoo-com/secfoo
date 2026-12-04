# Secfoo Gemini CLI Extension

Use the `secfoo` stdio MCP server (`uvx secfoo mcp serve`) or `/secfoo:<skill>` commands (`sast`, `secret-scanning`, `sca-reachability`, `threat-modeling`, `security-architecture-review`, `responsible-ai-compliance`, `prompt-review`, `deployment-readiness`, `third-party-risk-assessment`) to inspect code read-only and call `submit_report` to persist findings in `~/.secfoo`.

- Local by default: no portal API key is needed unless you run `secfoo cloud login` or set `SECFOO_CLOUD_API_KEY`.
- Never place credentials or tokens in repository files or `gemini-extension.json`.
