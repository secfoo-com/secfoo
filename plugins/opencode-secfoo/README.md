# `@secfoo/opencode-plugin`

Dependency-free OpenCode plugin shim forwarding OpenCode server plugin hooks (`tool.execute.before`, `tool.execute.after`, `session.created`, `session.idle`, `session.deleted`) to `secfoo hook <recipe> --host opencode`.

## Install via CLI

```bash
secfoo automations enable commit-guard --tool opencode
```

Or add the package to `opencode.json` / `opencode.jsonc`:

```json
{
  "plugins": ["@secfoo/opencode-plugin"]
}
```
