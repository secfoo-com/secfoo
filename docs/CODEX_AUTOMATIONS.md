# OpenAI Codex Automations (#246)

secfoo integrates with OpenAI Codex CLI, Codex desktop app, and Codex web automations.

## Hook Configuration

`secfoo automations enable <recipe> --host codex` writes `.codex/hooks.json` (project scope) or `$CODEX_HOME/hooks.json` (user scope). `hooks.json` is preferred over `[hooks]` in `config.toml` so only one format is active per layer.

### Trust Requirement

Non-managed project hooks in `.codex/hooks.json` must be **reviewed and trusted** in Codex before they execute. Never pass `--dangerously-bypass-hook-trust`.

Run diagnostics with:

```bash
secfoo automations doctor --tool codex
```

## Supported Events & Recipes

| Recipe | Codex Hook Event | Notes |
|---|---|---|
| `commit-guard` | `PreToolUse` (`^Bash$`) | Returns `permissionDecision: "deny"` with reason |
| `turn-review` | `Stop` | Returns `decision: "block"` when findings remain (loop-guarded via `stop_hook_active`) |
| `dependency-watch` | `PostToolUse` (`async: true`) | Runs asynchronously and surfaces findings on `Stop` |
| `session-brief` | `SessionStart` | Injects `additionalContext` |
| `session-flush` | `SessionEnd` | Synchronous flush capped at 3 s maximum |

## Sandbox & Outbox

Under Codex `workspace-write` sandboxes, outbound network calls from hooks may be blocked. secfoo automatically buffers reports to the local outbox so they are flushed when network access is available. `codex exec` recursion is prevented by secfoo's hook recursion guard.

## Shared Skills & Scheduled Tasks

- **Shared skills:** `.agents/skills/secfoo-fix-findings/SKILL.md` is read by both OpenAI Codex (`$secfoo-fix-findings` / `/skills`) and Antigravity without duplication.
- **Scheduled tasks:** See `examples/automations/codex-scheduled-baseline.md` for the ChatGPT/Codex scheduled-task prompt template.
