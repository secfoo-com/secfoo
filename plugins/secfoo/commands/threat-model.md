---
description: Build a Secfoo STRIDE / entry-point threat model for this repository and save the report.
---

Generate a Secfoo threat model for the current workspace (or target `$ARGUMENTS`):

1. Use the `threat-modeling` Secfoo skill (call `list_skills` or invoke prompt `threat-modeling`).
2. Map trust boundaries, assets, actors, entry points, and attack paths grounded in actual repository files and routes.
3. Persist the completed Markdown report with `submit_report(skill="threat-modeling", target="<workspace-root>", report=...)`.
4. Summarize key trust boundaries, top threats, and mitigations cleanly.
