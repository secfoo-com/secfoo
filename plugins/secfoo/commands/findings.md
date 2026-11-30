---
description: List or export Secfoo findings recorded in the local SQLite database (~/.secfoo).
---

Query or export stored Secfoo findings using the `secfoo` MCP server:

- Call `list_findings` (optionally filtered by `project`, `skill`, or `status`) to review structured findings recorded locally.
- If the user asks for SARIF or JSON Lines (e.g. `$ARGUMENTS` includes `sarif` or `jsonl`), call `export_findings(format="sarif"|"jsonl", ...)` instead.
- If a specific run UUID is requested, call `get_run(run_uuid=...)`.
- Group findings clearly by severity and file location without inventing unrecorded fields.
