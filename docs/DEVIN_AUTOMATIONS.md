# Devin Local & Devin Automations (#248)

secfoo supports **Devin Local** (CLI and Desktop) hooks and **Devin Automations** (cloud).

## Devin Local Hooks

- **Project config:** `.devin/hooks.v1.json` (root object maps event names directly to hook lists, with explicit `timeout` set on every hook).
- **User config:** `~/.config/devin/config.json` (`%APPDATA%\devin\config.json` on Windows).
- **Claude deduplication:** Devin Local also reads `.claude/settings.json` and `.claude/settings.local.json`. `secfoo automations enable --host devin` skips writing `.devin/hooks.v1.json` (`covered_by_claude`) when Claude hooks already cover the recipe to prevent double-firing.
- **Restricted Mode:** Hooks do **not** run when Devin is in Restricted Mode.
- **Legacy Windsurf Cascade:** Older event names (`pre_run_command`, `post_write_code`, etc.) are supported in `hosts/devin.py` for backwards compatibility with older desktop builds; new installations should use `.devin/hooks.v1.json`.
- **Recursion guard:** `devin -p … --permission-mode auto` nested reviews are guarded via `SECFOO_HOOK_ACTIVE`.

## Devin Cloud Automations

- See `examples/automations/devin-scheduled-baseline.md` and `examples/automations/devin-pr-review.md`.
- Note that `POST .../schedules` is legacy (returns 403 for migrated orgs); configure Automations via the Devin UI, "Schedule Devin", or Terraform (`devin_automation`).
