---
description: List open Secfoo security findings for this workspace, fix them, and re-run verification.
---

Resolve open Secfoo findings in the current workspace (`$ARGUMENTS` optional filter):

1. Call `list_findings` on the `secfoo` MCP server to retrieve open findings (prioritize Critical and High).
2. Inspect each affected file. If the finding has a CWE, call `get_secure_pattern` for it first. Then implement minimal secure fixes, and preserve existing tests and behavior.
3. Re-run the relevant Secfoo skill and call `submit_report(...)` to confirm closure.
