# GitHub Copilot Automations (CLI, VS Code, Cloud Agent)

One hook system works across Copilot CLI, VS Code agent mode, and the Copilot cloud agent:

| Recipe | Copilot Event | Behavior |
|---|---|---|
| `commit-guard` | `preToolUse` | Returns `permissionDecision: "deny"` when findings exceed threshold (`timeoutSec` set above recipe budget because 30s default fails open). |
| `secret-on-edit` | `postToolUse` | Non-blocking secret scan; returns `additionalContext` when findings are ready. |
| `pr-security-review` | `preToolUse` | On `git push` / `gh pr create`, scans the outgoing changes (`@{upstream}...HEAD`, falling back to the remote default branch) and returns `permissionDecision: "deny"` when findings exceed the threshold. |

## Setup

```bash
secfoo automations enable commit-guard --host copilot
```

- Writes `.github/hooks/secfoo.json` (project) or `~/.copilot/hooks/secfoo.json` (user) with a `bash` command (Linux, macOS and the Copilot cloud agent) and a `powershell` command (Windows). Re-running enable upgrades older `exec` + `args` entries in place.
- **Claude config dedup:** Copilot also reads `.claude/settings.json`; if a recipe is already enabled there at project scope, `secfoo automations enable --host copilot` skips writing a duplicate.
- **Cloud agent:** Copy [examples/ci/copilot-setup-steps.yml](../examples/ci/copilot-setup-steps.yml) to `.github/workflows/copilot-setup-steps.yml`. Because the Copilot cloud agent firewall only allows GitHub/Copilot hosts by default, allowlist your portal host or rely on the [secfoo GitHub Action](../action.yml) on the resulting PR.
