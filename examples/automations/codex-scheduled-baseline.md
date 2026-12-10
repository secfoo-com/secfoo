# Codex Scheduled Task: secfoo Baseline Review

Use this prompt template in the ChatGPT/Codex app or web UI for a scheduled `scheduled-baseline` automation (Codex scheduled tasks are configured in the app/web UI rather than the CLI):

```text
Run the `$secfoo-fix-findings` skill against the repository:
1. Execute `secfoo run --json` (delegate mode) or review current findings with secfoo.
2. Summarize any new critical or high findings introduced since the last baseline.
3. If the task runs in a network-restricted sandbox (`workspace-write`), leave the outbox artifacts in `.secfoo/outbox/` so `secfoo` flushes them on the next connected run.
```
