---
name: secfoo-fix-findings
description: Triage and remediate open secfoo security findings in the repository. Shared by OpenAI Codex (`$secfoo-fix-findings` / `/skills`) and Antigravity (`agy`).
---

# Fix secfoo Findings

1. Run `secfoo run --json` (or inspect `.secfoo/findings.json` if inside a network-restricted sandbox).
2. Group findings by severity (`critical`, `high`, `medium`, `low`).
3. Fix each finding with minimal, well-tested edits.
4. Re-run `secfoo run --json` and the project test suite to verify the findings are resolved.
