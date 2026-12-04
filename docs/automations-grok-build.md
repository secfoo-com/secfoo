# Grok Build (formerly Cursor) Automations (`#244`)

Searching for **Cursor** hooks/plugins? Cursor renamed to **Grok Build** on 2026-11-30 (`cursor.com/docs/*` → `docs.grok.com/build/*`).

- **Desktop / Repo Config:** `.cursor/hooks.json` (`--scope project`) and `~/.cursor/hooks.json` (`--scope user`), `"version": 1`.
- **Host Detection:** Detected from `CURSOR_VERSION` / `cursor_version` even when `CLAUDE_PROJECT_DIR` is also set as an alias.
- **Cloud Agent Notes:** Project-scoped `.cursor/hooks.json` command hooks run in cloud agents, whereas `sessionStart` and `sessionEnd` do not fire in cloud agents (`turn-review` / `commit-guard` flush queued telemetry automatically at hook end).
- **Terminal UI (`.grok/hooks/`) & CLI Follow-up:** Legacy `src/secfoo/agents/cursor.py` invokes `agent -p`; `.grok/hooks/` format for the `grok` TUI and dedicated `grok` adapter flag changes are tracked for follow-up verification once `grok` 2.x CLI is available on runner images.
- **Privacy Guarantee:** `user_email` and `transcript_path` from Grok Build hook payloads are strictly discarded before storage or portal upload.

| Tool | Version Checked | OS | Recipes & Behaviors Verified | Portal `trigger.host` |
|---|---|---|---|---|
| `grok-build` | Cursor Desktop `3.30.14` / schema `2.x` | Windows 11 | `beforeShellExecution`, `preToolUse`, `afterFileEdit`, `stop` (`loop_count`, `loop_limit: 2`), `sessionStart`, `user_email`/`transcript_path` redaction, `.cursor/hooks.json` merge | `grok-build` |
