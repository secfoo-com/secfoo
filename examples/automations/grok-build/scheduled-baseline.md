# Grok Build (formerly Cursor) Automation Template — Scheduled Baseline

> Renamed from **Cursor** (`agent` CLI) to **Grok Build** (`grok` CLI) on 2026-11-30 (`docs.grok.com/build/*`). Desktop continues reading `.cursor/hooks.json`.

## Scheduled Baseline Cloud Automation

Create this in Agents Window → **Automations** (`cursor.com/automations`) with:
- **Trigger:** Daily cron schedule (`0 3 * * *`) or GitHub `pull_request` event.
- **Secret:** Add `SECFOO_API_KEY` (`sfc_ingest_...`) in Automation environment secrets (never inside repository files).
- **Prompt:**

```markdown
Run a Secfoo security baseline on the default branch and report every run outcome:
1. Ensure `secfoo` is installed (`uvx secfoo --version || pip install secfoo`).
2. Execute `secfoo run --skill sast --skill secret-scanning --skill sca-reachability --target . --agent grok --json` (or `--agent agent` on legacy Cursor CLI 2026.x).
3. Summarize any High/Critical findings with `file:line`.
```
