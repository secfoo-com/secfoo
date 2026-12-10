# Devin Automation Template: GitHub PR Security Review

Trigger: **GitHub** (`pull_request` opened / synchronized).

## Preflight Script

```bash
pip install secfoo
secfoo cloud login --token "$SECFOO_API_KEY"
```

## Session Prompt

```text
Run diff-scoped `secfoo run --sast --secret-scanning --json` on the PR diff (`trigger.event = "pull_request"`), post findings as a concise PR review comment, and exit cleanly.
```
