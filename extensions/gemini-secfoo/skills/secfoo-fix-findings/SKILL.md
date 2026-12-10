---
name: secfoo-fix-findings
description: Triage and remediate open secfoo security findings in the repository.
---

# Fix secfoo Findings

1. Run `secfoo run --json` to inspect open findings.
2. Remediate critical and high findings first, then medium and low.
3. Re-run `secfoo run --json` and project tests to confirm the fix.
