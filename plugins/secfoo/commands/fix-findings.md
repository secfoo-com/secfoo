---
description: List open Secfoo findings for this project, fix them safely, and re-run to verify closure.
---

Follow this closed-loop remediation workflow:

1. Call the `secfoo` MCP tool `list_findings(target="<workspace-root>", status="open")` (or filter by severity `$ARGUMENTS` if given).
2. Inspect each reported `file:line` and finding details carefully; apply minimal, verified code fixes without introducing regressions.
3. Re-run the matching Secfoo skill (`sast`, `secret-scanning`, `sca-reachability`, etc.) on the modified files and persist the updated report via `submit_report(skill=..., target="<workspace-root>", report=...)` so resolved findings close automatically.
4. Report the updated open/closed finding counts cleanly.
