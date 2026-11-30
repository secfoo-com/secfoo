# Secfoo Cloud Status & Sign-In

Inspect Secfoo storage and sync configuration on this machine:

1. Call `cloud_status` from the `secfoo` MCP server and report `mode` (`local` or `connected`), `uploads_enabled`, `key_kind`, and `portal_url`.
2. Never place API keys inside `.cursor/mcp.json` or repository files.
3. To enable optional `app.secfoo.com` org portal sync, instruct the user to run `secfoo cloud login` (stored `0600` in `~/.secfoo/cloud.toml`) or export `SECFOO_CLOUD_API_KEY=sfc_ingest_...` in their shell environment. Read-only `sfc_view_*` keys stay strictly local.
