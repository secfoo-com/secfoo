# Gemini CLI & Antigravity (`agy`) Automations (`#247`)

Google migrated unpaid-tier / Google One Gemini CLI users to Antigravity (`agy`, `/docs/cli/gcli-migration/`). Both share `.agents/skills/` (generated once alongside OpenAI Codex under `#227`), while their hook formats differ:

| Detail | Gemini CLI (`--tool gemini-cli`) | Antigravity (`--tool antigravity`) |
|---|---|---|
| Config paths | `.gemini/settings.json` / `~/.gemini/settings.json` + extension `hooks/hooks.json` | `.agents/hooks.json` (workspace) / `~/.gemini/config/hooks.json` (global) |
| Timeout unit | **Milliseconds** (`timeout: 60000` default -> explicit `>= (budget+15)*1000`) | **Seconds** (`timeout: 30` default -> explicit `>= budget+15`) |
| Shell block event | `BeforeTool` → `decision: "deny"` | `PreToolUse` (`run_command`) → `decision: "deny"` |
| Turn-end event | `AfterAgent` → `decision: "deny"` (loop-guarded) | `Stop` → `decision: "continue"` (honors `continuationActive`) |
| Session start | `SessionStart` (`additionalContext`) | `SessionStart` (`injectSteps` + `additionalContext`) |
| Scheduled scans | None natively (use CI GitHub Action) | `schedule` / `/schedule` works per active session; use CI or cloud schedulers for persistent unattended baselines |

- **Extension install:** `gemini extensions install https://github.com/secfoo-com/secfoo` (extension hook definitions live in `hooks/gemini-extension-hooks.json` / generated `hooks/hooks.json` via `generate_gemini_extension_hooks_json()`).
- **Gemini CLI → Antigravity migration note:** Antigravity does **not** automatically load `~/.gemini/antigravity-cli/settings.json` hooks; run `secfoo automations enable <recipe> --tool antigravity` cleanly when moving from Gemini CLI. Shared skills in `.agents/skills/` work unchanged across both.

| Tool | Version Checked | OS | Payloads Verified | Portal `trigger.host` |
|---|---|---|---|---|
| `gemini-cli` | `0.38.1` schema | Windows / Linux | `BeforeTool`, `AfterTool` (no-deny), `AfterAgent`, `SessionStart`, ms timeout | `gemini-cli` |
| `antigravity` | `1.5.3` schema | Windows / Linux | `PreToolUse`, `PostToolUse`, `Stop` (`continuationActive`), `SessionStart`, `injectSteps` | `antigravity` |
