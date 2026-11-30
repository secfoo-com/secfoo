# Secfoo Security Scan

Run a Secfoo security assessment on the current workspace:

1. Call `list_skills` from the `secfoo` MCP server if needed, and load the requested skill (`sast` by default, or `secret-scanning` / `sca-reachability` / `threat-modeling` / `deployment-readiness`).
2. Follow the skill's methodology and exact output contract (`### [SEVERITY] F1: ...` plus `## Findings Register`).
3. Persist the completed Markdown report via `submit_report(skill=..., target="<workspace-root>", report=...)`.
4. Report severity counts, the stored run UUID, and whether cloud sync ran (`cloud_synced`), suggesting `secfoo serve` for interactive triage.
