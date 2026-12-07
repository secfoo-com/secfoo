---
description: Enable, disable, or inspect Secfoo automation hook recipes in this repository.
---

Manage Secfoo automation hooks for Claude Code based on `$ARGUMENTS`:

1. Run `secfoo automations list` to show available recipes (`commit-guard`, `secret-on-edit`, `pr-security-review`).
2. Run `secfoo automations status` and `secfoo automations doctor` to inspect active hooks and verify that `disableAllHooks` / `allowManagedHooksOnly` are not blocking execution.
3. If the user asks to enable or disable a recipe, run `secfoo automations enable <recipe> --host claude` (or `disable`).
