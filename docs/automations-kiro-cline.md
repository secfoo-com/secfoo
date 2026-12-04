# Automations for Kiro and Cline (`#251`)

Secfoo provides host adapters (`kiro` and `cline`), per-hook config management, and `File Save` debouncing across Kiro (IDE and CLI V3) and Cline.

## Kiro (IDE & CLI V3 `3.4+`)

Kiro uses one JSON file per hook under `.kiro/hooks/` (workspace) or `~/.kiro/hooks/` (CLI V3 user scope).

```bash
# Writes .kiro/hooks/secfoo-commit-guard.json
secfoo automations enable commit-guard --tool kiro

# Writes ~/.kiro/hooks/secfoo-dependency-watch.json (File Save trigger)
secfoo automations enable dependency-watch --tool kiro --scope user
```

- **File Save debouncing**: Repeated `File Save` triggers for the same `(recipe, path_set)` within `FILE_SAVE_DEBOUNCE_SECONDS` (15 s default) are skipped cleanly even when rapid keystrokes change file contents between saves.
- **Trigger normalization**: Handles `Pre Tool Use`, `Post Tool Use`, `File Save`, `PostFileSave`, `Agent Stop`, `Session Start`, `Session End`, and `Permission Request`.
- **Context injection**: Exit `0` stdout from `secfoo hook` is added directly to the Kiro agent context; `Pre Tool Use` denials exit `2`.

## Cline

Cline stores executable hook scripts per event in `.clinerules/hooks/` (project) or `~/Documents/Cline/Hooks/` (global; also reads legacy `~/Documents/Cline/Rules/Hooks/`).

```bash
secfoo automations enable commit-guard --tool cline
```

> **Important**: After running `secfoo automations enable --tool cline`, open the **Hooks** tab in the Cline UI and toggle the generated script(s) on before they execute.

- **Payload compatibility**: Parses both official `preToolUse.toolName` / `postToolUse.toolName` payloads and alternate `tool` field payloads alongside `taskMetadata.taskId`.
- **Output format**: Emits Cline's `{"cancel": true/false, "contextModification": "...", "errorMessage": "..."}` JSON contract.
