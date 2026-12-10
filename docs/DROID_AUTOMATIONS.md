# Factory Droid Automations (#249)

secfoo integrates with **Factory Droid** hooks using `.factory/hooks.json` (project) or `~/.factory/hooks.json` (user).

## Configuration & Matchers

- `secfoo automations enable <recipe> --host droid` writes `.factory/hooks.json` with explicit `timeout` values (Droid defaults to 60 s).
- `PostToolUse` uses the Droid edit matcher `Create|Edit|ApplyPatch`.
- `onFailure: "block"` is **never** emitted so secfoo hooks remain fail-open.

## Recursion Guard for `droid exec`

Factory Droid runs hooks under `droid exec`, which secfoo's `droid` agent adapter invokes for nested reviews. `secfoo hook ... --host droid` checks `SECFOO_HOOK_ACTIVE` (and `stop_hook_active` for `Stop` / `SubagentStop`) so nested `droid exec` invocations exit immediately without recursing.
