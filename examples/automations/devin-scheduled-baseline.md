# Devin Automation Template: Scheduled Baseline

Trigger: **Schedule** (recurring, e.g. daily at 06:00 UTC).

## Preflight Script

Select `SECFOO_API_KEY` as a secret for the preflight environment:

```bash
pip install secfoo
secfoo cloud login --token "$SECFOO_API_KEY"
```

> Note: Selected secrets are injected into the preflight script environment, so `secfoo cloud login` persists the token to `~/.secfoo/cloud.toml` on the session VM.

## Session Prompt

```text
Run `secfoo run --json` to generate the repository security baseline, summarize any new critical/high findings, and remediate issues cleanly.
```
