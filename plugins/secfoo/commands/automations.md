---
description: Enable, disable, or inspect Secfoo automation recipes in Claude Code.
---

Manage pre-built Secfoo automation hooks (`commit-guard`, `turn-review`, `dependency-watch`, `design-review`, `ai-feature-review`, `session-brief`, `session-flush`) for this repository or user profile:

- Check current status: run `secfoo automations status`
- Preview enabling a recipe safely: run `secfoo automations enable <recipe> --tool claude-code --scope project --dry-run`
- Enable a recipe (`$ARGUMENTS` if specified): run `secfoo automations enable <recipe> --tool claude-code --scope project` (or `--scope local` / `--scope user`)
- Disable a recipe: run `secfoo automations disable <recipe> --tool claude-code --scope project`
- Diagnose hook health or managed-policy blocks: run `secfoo automations doctor --tool claude-code`
