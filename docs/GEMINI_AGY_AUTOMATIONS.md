# Gemini CLI and Antigravity (`agy`) Automations (#247)

secfoo supports both **Gemini CLI** and **Antigravity (`agy`)**.

## Gemini CLI

- **Config:** `.gemini/settings.json` (`hooks` object with `BeforeTool`, `AfterTool`, `AfterAgent`, `SessionStart`, `SessionEnd`). `timeout` is in **milliseconds** (default `60000`).
- **Extension:** Installable from GitHub via `gemini extensions install` using `extensions/gemini-secfoo/` (`gemini-extension.json`, `hooks/hooks.json`, `commands/secfoo/fix-findings.toml`, `skills/secfoo-fix-findings/SKILL.md`).
- **Headless (`gemini -p`):** secfoo's `SECFOO_HOOK_ACTIVE` recursion guard prevents nested hook loops when `gemini -p` is used as a delegate runner.
- **AfterTool:** Never denies (denying `AfterTool` hides tool output in Gemini CLI); instead surfaces `additionalContext`.
- **AfterAgent:** `decision: "deny"` forces a retry and is loop-guarded via `stop_hook_active` / `retry_active`.

## Antigravity (`agy`)

- **Config:** `.agents/hooks.json` (workspace) or `~/.gemini/config/hooks.json` (global). Hooks in `~/.gemini/antigravity-cli/settings.json` are **not** loaded. `timeout` is in **seconds** (default `30`).
- **Events:** `PreToolUse` (`run_command`), `PostToolUse`, `Stop` (`decision: "continue"`, guarded by `continuationActive`), and `SessionStart` (`injectSteps`).
- **Skills:** `.agents/skills/<name>/SKILL.md` is shared with OpenAI Codex without duplication. Workflows are deprecated in favor of skills.
- **Scheduling:** Session schedules in `agy` do not replace CI; use CI or a cloud scheduler for `scheduled-baseline`.
- **Migration note:** Users migrating from Gemini CLI to Antigravity should install hooks via `secfoo automations enable <recipe> --host antigravity` rather than relying on `.gemini/settings.json` hook blocks carrying over automatically.
