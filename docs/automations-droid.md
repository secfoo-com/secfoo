# Factory Droid Automations (`#249`)

- **Configs:** `.factory/hooks.json` (`--scope project`) and `~/.factory/hooks.json` (`--scope user`). Note that `hooks.json` takes precedence over `settings.json` hooks for the same event.
- **Edit matcher:** `Create|Edit|ApplyPatch` on `PostToolUse`.
- **Timeout & Fail Open:** Droid defaults to 60 s; generated hooks specify explicit `timeout > budget_seconds` and **never** emit `onFailure: "block"` so errors always fail open cleanly.
- **Mandatory `droid exec` Recursion Guard:** Because `droid exec` loads project hooks even without interactive folder trust, `DroidAdapter` always injects `SECFOO_AUTOMATION_DEPTH=1` into nested subprocesses so `secfoo hook` exits `0` immediately without re-entering itself.

| Tool | Version Checked | OS | Payloads & Features Verified | Portal `trigger.host` |
|---|---|---|---|---|
| `droid` | `0.227.0` schema | Windows / Linux | `PreToolUse`, `PostToolUse` (`ApplyPatch`), `Stop`, `SessionStart`, `.factory/hooks.json` merge, no `onFailure: "block"`, `droid exec` recursion guard | `droid` |
