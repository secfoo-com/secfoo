# Secfoo Findings & Export

Inspect or export Secfoo findings stored locally (`~/.secfoo`):

- Call `list_findings` (optionally filtered by `project`, `skill`, or `status`) to summarize recorded findings.
- Call `export_findings(format="sarif"|"jsonl", ...)` if SARIF 2.1.0 or JSON Lines output is requested.
- Call `get_run(run_uuid=...)` when asked for details on a specific run UUID.
