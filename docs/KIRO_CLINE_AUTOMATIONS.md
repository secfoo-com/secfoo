# Kiro and Cline Automations (#251)

## Kiro (IDE & CLI)

- **Config:** `.kiro/hooks/secfoo-<recipe>.json` (workspace) or `~/.kiro/hooks/secfoo-<recipe>.json` (user), using `"version": "v1"` and explicit `timeout` (default 60 s).
- **Triggers:** Supports `PreToolUse`, `PostToolUse`, `FileSave` / `PostFileSave`, `AgentStop`, `SessionStart`, and `SessionEnd`.
- **Debouncing:** `should_run_debounced(...)` prevents duplicate `FileSave` runs within the debounce window.

## Cline

- **Config:** `.clinerules/hooks/<Event>` (project) or `~/Documents/Cline/Hooks/<Event>` (user).
- **Activation:** Hook scripts are written executable (`0755`) and must be enabled in the **Cline Hooks tab**.
- **Events & Payloads:** Supports `PreToolUse`, `PostToolUse` (both `.postToolUse.toolName` and `.postToolUse.tool`), `TaskComplete`, `TaskCancel`, and `UserPromptSubmit`.
