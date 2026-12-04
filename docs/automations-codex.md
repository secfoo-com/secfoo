# OpenAI Codex Automations (`#246`)

- **Configs:** `$CODEX_HOME/hooks.json` (default `~/.codex/hooks.json` via `--scope user`) or `.codex/hooks.json` (`--scope project`). `hooks.json` is written cleanly so you never mix `[hooks]` inside `config.toml` on the same layer.
- **Trust requirement:** Non-managed hooks require explicit user trust approval in Codex (`--dangerously-bypass-hook-trust` is never generated). Run `secfoo automations doctor --tool codex` to inspect config conflicts or disabled `[features]` flags.
- **Sandbox & Outbox:** Under `workspace-write`, outbound portal pushes fail with network errors inside the sandbox and are queued automatically in Secfoo's SQLite outbox (`#241`), then flushed at the next non-sandboxed `secfoo` invocation or `secfoo cloud sync`.
- **Shared Skills:** `.agents/skills/<name>/SKILL.md` (`#227`) serves both Codex and Antigravity (`#247`) from a single generated tree.
- **`codex exec` note:** Headless nested runs inherit `SECFOO_AUTOMATION_DEPTH=1` from `CodexAdapter` so any hooks executing under `codex exec` exit cleanly without recursion.

| Tool | Version Checked | OS | Recipes & Features Verified | Portal `trigger.host` |
|---|---|---|---|---|
| `codex` | `0.172.0` (schema / adapter baseline) | Windows / Linux | `PreToolUse`, `PostToolUse` (`async: true`), `Stop`, `SessionStart`, `SessionEnd` (`timeout: 2`), `$CODEX_HOME/hooks.json` merge, `doctor`, recursion guard | `codex` |
