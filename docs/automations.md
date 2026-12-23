# Secfoo Automations (`docs/automations.md`)

Secfoo automations let AI coding tools run targeted security checks automatically on tool calls, file edits, turn completion, and scheduled runs — using one shared entrypoint (`secfoo hook <recipe> --host <tool>`).

## Claude Code (Reference Implementation)

Secfoo integrates with Claude Code across five hook lifecycle events and three settings scopes:

| Recipe | Claude Code Event | Behavior |
|---|---|---|
| `commit-guard` | `PreToolUse` (`Bash`) | Denies `git commit` / `git push` / `gh pr create` when findings at or above `--fail-on` exist (`permissionDecision: "deny"`). Backgrounds cleanly if over budget. |
| `secret-on-edit` | `PostToolUse` (`Write\|Edit`) | Non-blocking secret scan on edited files (`async: true` in both the plugin `hooks.json` and `secfoo automations enable --host claude`). |
| `pr-security-review` | `PreToolUse` (`Bash`) | Scans outgoing changed files (`@{upstream}...HEAD`, falling back to `origin/main` or `origin/master`) on `git push` / `gh pr create`; blocks when findings exceed `--fail-on`. |

### Enable / disable by scope

```bash
secfoo automations list
secfoo automations enable commit-guard --host claude --scope project
secfoo automations enable commit-guard --host claude --scope local
secfoo automations enable commit-guard --host claude --scope user
secfoo automations status
secfoo automations doctor
secfoo automations disable commit-guard --host claude --scope user
```

Pass `--scope [project|local|user]` on `enable` and `disable` (`project` is the default). `local` is supported for hosts with a local settings file (`claude`); `status` and `doctor` inspect both project- and user-scope hooks.

In Claude Code, settings can live at:
- **Project (shared):** `.claude/settings.json`
- **Local (gitignored):** `.claude/settings.local.json`
- **User (global):** `~/.claude/settings.json`

`secfoo automations doctor` checks these files for `disableAllHooks: true` and `allowManagedHooksOnly: true`.

### Host prerequisites ("before it runs")

Run `secfoo automations doctor` to verify local hook config files, and ensure host-specific trust settings are enabled:

- **Claude Code:** Confirm `disableAllHooks` and `allowManagedHooksOnly` are not blocking project hooks (`secfoo automations doctor` checks all three settings scopes).
- **Gemini CLI:** Ignores project hooks in untrusted folders; trust the workspace interactively, pass `--skip-trust`, or set `GEMINI_CLI_TRUST_WORKSPACE=true`.
- **Codex:** Requires the project to be trusted *and* each hook approved in `/hooks` before it executes.
- **Cline:** Requires hooks to be enabled in Cline's **Hooks** tab.

### Plugin commands & hooks

The `secfoo` Claude Code plugin (`plugins/secfoo/`) ships:
- `hooks/hooks.json` for `PreToolUse`, `PostToolUse`, and `Stop`
- `/secfoo:automations` (`commands/automations.md`)
- `/secfoo:fix-findings` (`commands/fix-findings.md`)

### Recursion guard

`secfoo hook` sets `SECFOO_HOOK_ACTIVE=1` for delegated scans so nested agent invocations never re-trigger hooks.

### Cloud scheduled task example

```bash
SECFOO_API_KEY="$SECFOO_API_KEY" secfoo run \
  --agent claude --target . --depth standard \
  --skill sast --skill secret-scanning --skill sca-reachability --json --rescan
```
