# Grok Build (formerly Cursor) Automations

> Cursor was renamed to **Grok Build** (`2026-11-30`). The desktop app and project hook config continue to use `.cursor/hooks.json` (`"version": 1`).

## Recipe mapping

| Recipe | Grok Build event | Behavior |
|---|---|---|
| `commit-guard` | `beforeShellExecution` | Denies `git commit` / `git push` / `gh pr create` with `permission: "deny"` + `user_message` + `agent_message`. |
| `secret-on-edit` | `afterFileEdit` | Non-blocking secret check on edited files. |
| `pr-security-review` | `beforeShellExecution` | On `git push` / `gh pr create`, scans the outgoing changes (`@{upstream}...HEAD`, falling back to the remote default branch) and denies with `permission: "deny"` when findings exceed the threshold. |

## Setup

```bash
secfoo automations enable commit-guard --host grok-build
secfoo automations enable pr-security-review --host grok-build
```

## Privacy & Cloud Agents

- **PII stripping:** `user_email` and `transcript_path` from Grok Build stdin payloads are never stored in `HookEvent` or forwarded to run records.
- **Cloud agents:** Project hooks in `.cursor/hooks.json` run in cloud agents (`sessionStart` and `sessionEnd` do not run in cloud agents, so flush occurs at `stop`).
- **Terminal UI (`grok`):** `.grok/hooks/` format is separate from `.cursor/hooks.json` and is not yet auto-managed by `secfoo automations enable`.
