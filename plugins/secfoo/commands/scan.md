---
description: Run a Secfoo security scan (SAST, secret scanning, or SCA reachability) and save findings locally.
---

Run a Secfoo security assessment on the current workspace (or target path `$ARGUMENTS` if provided):

1. Call the `secfoo` MCP tool `list_skills` if needed, or load the appropriate Secfoo skill (`sast` by default, or `secret-scanning` / `sca-reachability` / `deployment-readiness` if requested in `$ARGUMENTS`).
2. Inspect the workspace and follow the loaded skill's full analysis methodology and exact output contract (`### [SEVERITY] F1: ...` plus `## Findings Register`).
3. Persist the completed Markdown report by calling `submit_report(skill=..., target="<workspace-root>", report=...)`.
4. Summarize the run UUID, finding severity counts, whether cloud sync ran (`cloud_synced`), and recommend `secfoo serve` to inspect findings in the dashboard.
