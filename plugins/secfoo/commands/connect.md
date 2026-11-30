---
description: Check local vs app.secfoo.com cloud sync status and see how to sign in safely.
---

Check how Secfoo stores and syncs runs on this machine:

1. Call the `secfoo` MCP tool `cloud_status` and report:
   - `mode` (`local` vs `connected`)
   - `uploads_enabled` (`false` unless a valid `sfc_ingest_*` key is configured)
   - `key_kind` (`none`, `view`, `ingest`, or `invalid`)
   - `portal_url` (when configured)
2. Never ask the user to paste API keys into `.mcp.json` or repository files.
3. If the user wants to enable or switch org portal sync (`app.secfoo.com`), explain:
   - Interactive CLI login (writes `0600` `~/.secfoo/cloud.toml`): `secfoo cloud login`
   - Or environment variable: `SECFOO_CLOUD_API_KEY=sfc_ingest_...`
   - Read-only `sfc_view_*` keys stay local and never upload.
