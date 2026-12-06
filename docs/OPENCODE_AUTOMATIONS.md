# OpenCode Automations (#250)

OpenCode uses TypeScript/JavaScript plugins instead of JSON hook config files.

## Installation

- **Project:** `secfoo automations enable <recipe> --host opencode` writes `.opencode/plugins/secfoo.ts`.
- **User (global):** `~/.config/opencode/plugins/secfoo.ts`.
- **Disable:** `secfoo automations disable <recipe> --host opencode` removes only `secfoo.ts`.

## Design & Security

- The plugin is dependency-free and spawns `secfoo hook <recipe> --host opencode` with `shell: false` (no shell interpolation, no `eval`).
- **Recursion guard:** Checks `SECFOO_HOOK_ACTIVE=1` and `SECFOO_AUTOMATION_DEPTH > 0` before spawning `secfoo` (protecting nested `opencode run --pure` invocations).
- **Session feedback:** Uses `ctx.session.prompt` on `session.idle` and `ctx.session.synthetic` on `tool.execute.after` / `session.created`.
