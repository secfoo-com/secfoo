# Secfoo Automations & Hook Framework

Pre-built security automations for AI coding tools (`#240`, `#242`). Every recipe is **off by default** and reports its outcome (`success`, `skipped`, `failed`, `timeout`, `not_submitted`) cleanly via `#241`.

## Quick Start

```bash
secfoo automations list
secfoo automations enable commit-guard --tool claude-code --scope project --dry-run
secfoo automations enable commit-guard --tool claude-code --scope project
secfoo automations status
secfoo automations doctor
```

## Built-in Recipes (`src/secfoo/automations/recipes/*.toml`)

| Recipe | Trigger Event | Skills | Blocking | Default Mode |
|---|---|---|---|---|
| `commit-guard` | `pre_shell` (`git commit/push`, `gh pr create`) | `secret-scanning`, `sast` | Yes (`high`) | `delegate` |
| `turn-review` | `turn_end` | `sast` | Yes (`high`, loop-guarded) | `delegate` |
| `dependency-watch` | `post_edit`, `file_save` | `sca-reachability` | No (background) | `delegate` |
| `design-review` | `post_edit`, `file_save` | `threat-modeling`, `security-architecture-review` | No (background) | `delegate` |
| `ai-feature-review` | `post_edit`, `file_save` | `responsible-ai-compliance`, `prompt-review` | No (background) | `delegate` |
| `session-brief` | `session_start` | — (local DB read `<1s`) | No | `host` |
| `session-flush` | `session_end` | — (`not_submitted` + outbox flush) | No | `host` |
| `fix-findings` | `manual` | On-demand skill/command | No | `host` |
| `scheduled-baseline` | `schedule` | `sast`, `secret-scanning`, `sca-reachability` | No | `delegate` |

## Safety & Fail-Open Guarantees

1. **Recursion guard:** Nested CLI reviews launched by `secfoo` carry `SECFOO_AUTOMATION_DEPTH=1` (and `--settings` hook-disable on Claude Code). `secfoo hook` exits `0` immediately when `SECFOO_AUTOMATION_DEPTH` is set.
2. **Untrusted hook payloads:** Paths from stdin JSON are resolved inside `workspace_roots`, filtered through built-in excludes, and never passed to a shell. `user_email`, `transcript_path`, prompts, and tool arguments are never transmitted to the portal.
3. **Fail open:** Internal errors, missing keys, or budget timeouts allow the developer action and record the local/outbox status cleanly.

## Tool Guides & Verification Matrix

### Claude Code (Reference Implementation — `#243`)

- **Settings scopes:** `~/.claude/settings.json` (`user`), `.claude/settings.json` (`project`), `.claude/settings.local.json` (`local`), plus plugin `plugins/secfoo/hooks/hooks.json` (generated disabled by default via `scripts/build_plugins.py --hooks`).
- **On-the-fly control:** `secfoo automations enable commit-guard --tool claude-code --scope project` or `/secfoo:automations` inside Claude Code; fix findings end-to-end with `/secfoo:fix-findings`.
- **Cloud `/schedule` baseline task example:**
  ```yaml
  # Trigger: Daily schedule in Claude Code Web/Cloud (`/schedule`)
  # Secrets: set SECFOO_API_KEY (sfc_ingest_...) in the scheduled task environment
  prompt: |
    Install or run secfoo on the default branch and push full baseline telemetry:
    pip install secfoo || uvx secfoo
    secfoo run --skill sast --skill secret-scanning --skill sca-reachability --target . --agent claude --json
  ```
- **Admins & diagnostics:** Run `secfoo automations doctor --tool claude-code` to detect `disableAllHooks` or `allowManagedHooksOnly` blocks.

| Tool | Version Checked | OS | Recipes & Commands Tested | Portal `trigger.host` |
|---|---|---|---|---|
| `claude-code` | `2.1.273 (Claude Code)` | Windows 11 | `claude plugin validate .` & `./plugins/secfoo`; `PreToolUse`, `PostToolUse`, `Stop`, `SessionStart`, `SessionEnd` fixture round trips; `enable`/`disable` across 3 scopes; `SECFOO_AUTOMATION_DEPTH=1` + `--settings disableAllHooks` guard | `claude-code` |
