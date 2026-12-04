# GitHub Copilot Automations (`#245`)

Covers Copilot CLI, VS Code agent mode, and GitHub Copilot cloud agent.

- **Configs:** `.github/hooks/secfoo.json` (project & cloud agent) and `~/.copilot/hooks/secfoo.json` / `$COPILOT_HOME/hooks/secfoo.json` (user), using `exec` + `args` and explicit `timeoutSec` (> recipe budget, overriding Copilot's 30 s default).
- **Agent Plugins 1.0:** Pre-generated plugin hooks live at `plugins/copilot-secfoo/com.github.copilot/hooks/hooks.json`.
- **Cloud Agent Environment & Firewall:**
  1. Copy `examples/automations/copilot/copilot-setup-steps.yml` to `.github/workflows/copilot-setup-steps.yml` on the default branch.
  2. Set `SECFOO_API_KEY` (`sfc_ingest_...`) as a Copilot Agents secret and allowlist your portal host (e.g. `app.secfoo.com`) in Copilot repository/organization firewall settings.
  3. **Fallback when firewall blocks portal egress:** `secfoo hook` notices the queued run in its output; when the PR opens, run `secfoo-com/secfoo@main` GitHub Action on `pull_request` (joined via `trigger.session_ref`).
- **Cross-config note:** Copilot reads `.claude/settings.json`; secfoo's host detector (`detect_host`) + de-duplication window prevent duplicate runs when both configs exist.
- **JetBrains Copilot note:** JetBrains Copilot plugin MCP setup is covered under `#227`; unified `.github/hooks/` lifecycle triggers for JetBrains remain pending vendor parity confirmation.

| Surface | Version Checked | OS | Payloads & Features Tested | Portal `trigger.host` |
|---|---|---|---|---|
| Copilot CLI (`@github/copilot`) | `1.0.117` (adapter fixture) / camelCase schema | Windows / Linux | `preToolUse`, `postToolUse`, `agentStop`, `sessionStart`, `exec/args`, recursion guard | `copilot` |
| VS Code Agent Mode | PascalCase / snake_case schema | Windows / Linux | `PreToolUse`, `PostToolUse`, `Stop`, `SessionStart`, `timeoutSec` | `copilot` |
