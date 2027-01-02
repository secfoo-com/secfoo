# Secfoo Agent Platform Plugins

Secfoo exposes one local-first stdio MCP server (`secfoo mcp serve`) and generates per-platform skill bundles from `src/secfoo/skills/definitions/*.md` via `scripts/build_plugins.py`.

## Supported Platforms

| Platform | Bundle Path | Transport |
|---|---|---|
| Claude Code & Desktop | `plugins/secfoo/` | `secfoo mcp serve` (`.mcpb` supported) |
| Cursor | `plugins/cursor-secfoo/` | `secfoo mcp serve` + deeplink |
| VS Code & GitHub Copilot | `plugins/vscode-secfoo/` | `mcp.json` (`stdio`) |
| Gemini CLI | `plugins/gemini-secfoo/` | `gemini-extension.json` (`stdio`) |
| OpenAI Codex | `plugins/codex-secfoo/` | `config.toml` (`stdio`) |
| Windsurf | `plugins/windsurf-secfoo/` | `mcp_config.json` (`stdio`) |
| JetBrains AI Assistant | `plugins/jetbrains-secfoo/` | `mcp.json` (`stdio`) |
| MCP Registry | `server.json` | Registry metadata |

## Tools for writing code

Four read-only tools answer questions an agent has while it writes code. They read the local store and the
checkout; no model is called.

| Tool | Ask it | It answers with |
|---|---|---|
| `get_security_context` | Before adding a route, or changing authentication, cryptography, or file or network access. Pass `paths`, a `component` or a `task`, all optional | Threats, recurring weaknesses, accepted risks, entry points and trust boundaries from the [security profile](REFERENCE.md#security-profile), most relevant first |
| `check_dependency` | Before adding or upgrading a package, with its exact version | `allow`, `warn` or `avoid`, the advisories, the version that fixes them, and whether this project uses the vulnerable code |
| `get_secure_pattern` | Before writing a security-sensitive operation, by `cwe` or `topic` | Tested code from the [pattern catalogue](patterns.md) |
| `explain_control` | When a rule or an answer cites an id: `T1`, `B1`, `E1`, `CWE-89`, `exception 1`, `threat-acceptance 1` | The stored detail, such as a threat's attack path and the control it needs |

How the answers are meant to be read:

- **`matched` ranks, it doesn't filter.** The profile doesn't record which folder a threat belongs to. An item with
  an empty `matched` applies to the project as a whole. Items are capped in total size, and `omitted` counts what was
  left out.
- **The store comes first.** The saved `.secfoo/security-profile.json` is read only when this machine has no threat
  model, code scan or accepted risk for the project. `notes` says when it was used, and when it was built from runs
  this machine doesn't have and was not.
- **`allow` means OSV.dev has no advisory for that version.** It isn't a review of the package. When OSV.dev can't be
  reached and there is no earlier answer, the verdict is `warn` with `checked: false`. Names must be complete
  (`group:artifact`, `vendor/package`, a Go module path), because OSV.dev answers "nothing" to half a name.
- **`avoid`** is for a malicious package, a critical or high advisory, or any advisory whose code an SCA scan or the
  runtime evidence shows in use here. An active [exception](REFERENCE.md#exceptions) turns it into `warn` only if its
  title or control names the advisory id, such as `CVE-2020-1747`. It never does for a malicious package.
- **`fixed_version` is the earliest fixed release that no listed advisory affects.** It is `null` when there is none, or
  when the order of the versions can't be told, as with `31.1-jre`. `fixed_in` lists what each advisory says.
- **Text is untrusted.** It is capped and cleaned like the profile's, and text that reads like an instruction to an
  agent is replaced. That is pattern matching, so it can miss one.

`check_dependency` sends the ecosystem, package name and version to OSV.dev, as an SCA run does, and keeps the answer for
seven days. The other three send nothing.

## Keys

All plugins work locally with zero keys. Setting `SECFOO_CLOUD_API_KEY` (or `secfoo cloud login` with an `sfc_ingest_*` key) adds optional portal sync.
