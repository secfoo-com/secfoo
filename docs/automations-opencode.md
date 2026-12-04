# Automations for OpenCode (`#250`)

OpenCode uses dependency-free JavaScript/TypeScript plugins rather than a JSON hooks file. Secfoo provides a single-file TypeScript shim targeting OpenCode 1.18+ server plugin hooks (`tool.execute.before`, `tool.execute.after`, `session.created`, `session.idle`, `session.deleted`).

## Enable via CLI

```bash
# Project scope (writes .opencode/plugins/secfoo.ts)
secfoo automations enable commit-guard --tool opencode

# User scope (writes ~/.config/opencode/plugins/secfoo.ts)
secfoo automations enable turn-review --tool opencode --scope user

# Disable (removes only the secfoo-managed secfoo.ts when no recipes remain)
secfoo automations disable commit-guard --tool opencode
```

Or install [`plugins/opencode-secfoo`](../plugins/opencode-secfoo/README.md) (`@secfoo/opencode-plugin`) in `opencode.json`:

```json
{
  "plugins": ["@secfoo/opencode-plugin"]
}
```

## Recipe Mapping

| Recipe | OpenCode Hook | Behavior |
|---|---|---|
| `commit-guard` | `tool.execute.before` (`bash`, `shell`, `run_command`) | Throws on High/Critical findings to block commit |
| `turn-review` | `session.idle` | Calls `ctx.session.prompt` on findings (loop-guarded) |
| `dependency-watch` | `tool.execute.after` (`edit`, `write`, `multiedit`) | Injects findings via `ctx.session.synthetic` |
| `session-brief` | `session.created` | Calls `ctx.session.synthetic` with open High+ findings |
| `session-flush` | `session.deleted` | Flushes offline cloud outbox |

## Recursion Guard & Security

- Nested `secfoo` delegate runs invoke `opencode run --pure` (`src/secfoo/agents/opencode.py`), and `plugins/opencode-secfoo/secfoo.ts` also checks `SECFOO_AUTOMATION_DEPTH` before spawning `secfoo hook`.
- All `secfoo` invocations use `spawnSync` with an explicit argv array (`shell: false`) and never execute `eval` on event payloads.
- Fixture & Node shim verified against OpenCode `1.18.34` adapter metadata; portal payload reports `trigger.host = "opencode"`.
