# Devin Local & Cloud Automations (`#248`)

- **Devin Local configs:** `.devin/hooks.v1.json` (`--scope project`, event keys at root level) and `~/.config/devin/config.json` / `%APPDATA%\devin\config.json` (`--scope user`, under `hooks`).
- **Legacy `.windsurf/` note:** Devin Local still imports legacy `.windsurf/` rules/skills, but Secfoo targets `.devin/hooks.v1.json` (Devin 1.x+) rather than legacy Cascade event names (`pre_write_code`, `pre_run_command`) to keep event semantics consistent.
- **Explicit timeout & Restricted Mode:** Devin documents no default timeout, so Secfoo writes explicit `timeout` into every hook entry; `secfoo automations doctor --tool devin` warns about Restricted Mode.
- **Double-firing protection:** Because Devin also reads `.claude/settings.json`, `DEVIN_SESSION_ID` / `DEVIN_HOME` overrides host detection to `devin` and de-duplication prevents double-running overlapping recipes.
- **Cloud Automations & Secret Hygiene:** Configure scheduled / GitHub PR Automations (`examples/automations/devin/automations.yaml`). **Secret note:** Devin injects selected secrets into **preflight** scripts; if your org only exposes `SECFOO_API_KEY` during preflight (not session runtime), run `secfoo cloud login --api-key "$SECFOO_API_KEY"` during preflight (noting `~/.secfoo/cloud.toml` then persists on that ephemeral VM for the session).

| Tool | Version Checked | OS | Payloads & Features Verified | Portal `trigger.host` |
|---|---|---|---|---|
| `devin` | `1.0` schema (Local + Automations) | Windows / Linux | `PreToolUse` (exit `2` block), `PostToolUse`, `Stop` (`decision: "block"`), `SessionStart`, `.devin/hooks.v1.json`, `.claude` dedupe, `DevinAdapter` recursion guard | `devin` |
