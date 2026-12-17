# Secfoo Automations (`docs/automations.md`)

Secfoo automations let AI coding tools run targeted security checks automatically on tool calls, file edits, turn completion, and scheduled runs — using one shared entrypoint (`secfoo hook <recipe> --host <tool>`).

## Claude Code (Reference Implementation)

`secfoo automations enable --host claude` writes these hooks:

| Recipe | Claude Code Event | Behavior |
|---|---|---|
| `commit-guard` | `PreToolUse` (`Bash`) | Denies `git commit` / `git push` / `gh pr create` when findings at or above `--fail-on` exist (`permissionDecision: "deny"`). Backgrounds cleanly if over budget. |
| `secret-on-edit` | `PostToolUse` (`Write\|Edit`) | Non-blocking secret scan on edited files (`async: true`, so it never holds the agent). |
| `pr-security-review` | `PreToolUse` (`Bash`) | Reviews the turn's changes before `gh pr create` / `git push`; denies the command if findings reach `--fail-on`. Other shell commands pass through. |

Every hook gets a `timeout` of 150 s.

### Enable / disable by scope

```bash
secfoo automations list
secfoo automations enable commit-guard --host claude
secfoo automations status
secfoo automations doctor
secfoo automations disable commit-guard --host claude
```

In Claude Code, settings can live at:
- **Project (shared):** `.claude/settings.json`
- **Local (gitignored):** `.claude/settings.local.json`
- **User (global):** `~/.claude/settings.json`

`secfoo automations doctor` checks these files for `disableAllHooks: true` and `allowManagedHooksOnly: true`.

### Plugin commands & hooks

The `secfoo` Claude Code plugin (`plugins/secfoo/`) ships:
- `hooks/hooks.json` for `PreToolUse` (`commit-guard`), `PostToolUse` (`secret-on-edit`, `async: true`), and `Stop` (`pr-security-review`)
- `/secfoo:automations` (`commands/automations.md`)
- `/secfoo:fix-findings` (`commands/fix-findings.md`)

The `pr-security-review` recipe only acts on `pre_shell` events today, so the plugin's `Stop` hook does not run a review; use `secfoo automations enable pr-security-review --host claude` to get the `PreToolUse` hook above.

## Before it runs: per-host checklist

All hosts need `secfoo` on the `PATH` the coding tool uses to run hooks. Some hosts also ignore hooks until you trust or approve them:

| Host | Before the hooks run | Checked by `doctor` |
|---|---|---|
| Claude Code (`claude`) | No `disableAllHooks: true` or `allowManagedHooksOnly: true` in the project, local, or user settings. | Yes |
| Gemini CLI (`gemini`) | Project hooks are ignored in an untrusted folder. Trust the folder interactively, start with `--skip-trust`, or set `GEMINI_CLI_TRUST_WORKSPACE=true`. | No |
| Codex (`codex`) | Trust the project, then approve each secfoo hook in `/hooks`. | Hook config only (not trust/approval) |
| Cline (`cline`) | Turn hooks on in Cline's Hooks tab. `enable` will not overwrite an existing hook script for the same event. | No |
| Devin (`devin`) | Hooks do not run in Restricted Mode. | Missing timeouts only |
| Cursor, Grok Build, Antigravity, Copilot, Kiro, Droid | No extra step known beyond `secfoo` on `PATH`. | Invalid JSON only |
| OpenCode (`opencode`) | No extra step known beyond `secfoo` on `PATH`. | No |

See [`GROK_BUILD_AUTOMATIONS.md`](GROK_BUILD_AUTOMATIONS.md) for Grok Build details.

### Recursion guard

`secfoo hook` sets `SECFOO_HOOK_ACTIVE=1` for delegated scans so nested agent invocations never re-trigger hooks.

### Cloud scheduled task example

```bash
SECFOO_API_KEY="$SECFOO_API_KEY" secfoo run \
  --agent claude --target . --depth standard \
  --skill sast --skill secret-scanning --skill sca-reachability --json --rescan
```
