# OpenAI Codex Scheduled Task Template — Scheduled Baseline

Created in the ChatGPT / Codex desktop app or web dashboard (`learn.chatgpt.com/docs/automations`).

- **Schedule:** Daily or weekly on the default branch.
- **Credentials:** Set `SECFOO_API_KEY` (`sfc_ingest_...`) if using team cloud execution, or configure `secfoo cloud login` locally for desktop scheduled runs.

## Prompt Template (Host Mode via `.agents/skills/`)

```markdown
Run the shared Secfoo security skills (`$sast`, `$secret-scanning`, `$sca-reachability`) from `.agents/skills/` against this repository and persist each report via `secfoo` MCP `submit_report`.
```

## Prompt Template (Delegate Mode)

```bash
secfoo run --skill sast --skill secret-scanning --skill sca-reachability --target . --agent codex --json
```
