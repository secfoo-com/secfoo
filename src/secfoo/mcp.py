"""Bridges secfoo's portable MCP server config (settings.py) to each agent
CLI's own mechanism for it. These differ a lot by CLI (verified directly
against each `--help` output, Aug 2026):

- claude: supports `--mcp-config <file>`, which loads servers scoped to just
  that one invocation -- no global state touched. Handled automatically by
  ClaudeAdapter on every run; no explicit sync step needed.
- gemini: has a `gemini mcp add <name> <commandOrUrl> ...` subcommand that
  registers a server persistently (user or project scope). No per-invocation
  file flag exists, so this must be done once via `secfoo mcp sync`.
- agent (Cursor): has no `mcp add` subcommand at all -- servers are defined
  by editing `~/.cursor/mcp.json` directly, then approved via
  `agent mcp enable <name>`. `secfoo mcp sync` does that merge.
- codex: reads `~/.codex/config.toml` (`[mcp_servers.<name>]`). secfoo does not
  use per-run `-c` overrides: command, URL and header values would appear in the
  process table (`ps`). `secfoo mcp sync` instead merges them into config.toml
  (comments and formatting preserved) with 0600 permissions.
- opencode: reads `$OPENCODE_CONFIG` or `~/.config/opencode/opencode.json`
  (`mcp.servers.<name>`, verified against `opencode v2.2.5`). `secfoo mcp sync`
  merges local (`type: "local"`, `command: [...]`, `environment`) and remote
  (`type: "remote"`, `url`, `headers`) entries with 0600 permissions.
- copilot: supports `--additional-mcp-config @<file>`, which loads servers scoped
  to just that one invocation -- no global state touched. Handled automatically
  by CopilotAdapter on every run; no explicit sync step needed.
- droid (Factory Droid): reads `~/.factory/mcp.json` (`mcpServers.<name>`).
  `secfoo mcp sync` merges stdio and HTTP/SSE entries with 0600 permissions.
- devin (Devin CLI): reads `~/.config/devin/mcp_config.json` (or
  `%APPDATA%\\devin\\mcp_config.json` on Windows) (`mcpServers.<name>`).
  `secfoo mcp sync` merges entries with 0600 permissions.
- agy (Antigravity): agy 1.5.3 exposes an `agy mcp` subcommand, but secfoo does
  not yet automate syncing with agy's configuration. `secfoo mcp sync --agent agy`
  refuses with a clear error.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import tomlkit
from tomlkit.exceptions import TOMLKitError

from secfoo.config import STORE_DIR, write_private_text
from secfoo.settings import MCPServerConfig

logger = logging.getLogger(__name__)

CLAUDE_MCP_CONFIG_PATH = STORE_DIR / "claude-mcp-config.json"
COPILOT_MCP_CONFIG_PATH = STORE_DIR / "copilot-mcp-config.json"
CURSOR_MCP_CONFIG_PATH = Path.home() / ".cursor" / "mcp.json"
# None = resolve at call time from $CODEX_HOME (Codex's own override), falling
# back to ~/.codex. Tests set this to a fixed path.
CODEX_CONFIG_PATH: Path | None = None
# None = resolve at call time from $OPENCODE_CONFIG / $XDG_CONFIG_HOME, falling
# back to ~/.config/opencode/opencode.json. Tests set this to a fixed path.
OPENCODE_CONFIG_PATH: Path | None = None
DROID_CONFIG_PATH: Path | None = None
DEVIN_CONFIG_PATH: Path | None = None


def codex_config_path() -> Path:
    """The config.toml Codex itself reads: $CODEX_HOME/config.toml when set."""
    if CODEX_CONFIG_PATH is not None:
        return CODEX_CONFIG_PATH
    home = os.environ.get("CODEX_HOME")
    return (Path(home).expanduser() if home else Path.home() / ".codex") / "config.toml"


def opencode_config_path() -> Path:
    """The opencode.json OpenCode reads: $OPENCODE_CONFIG, then $XDG_CONFIG_HOME/opencode/opencode.json."""
    if OPENCODE_CONFIG_PATH is not None:
        return OPENCODE_CONFIG_PATH
    explicit = os.environ.get("OPENCODE_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "opencode" / "opencode.json"


def droid_config_path() -> Path:
    """The mcp.json Factory Droid reads (~/.factory/mcp.json)."""
    if DROID_CONFIG_PATH is not None:
        return DROID_CONFIG_PATH
    return Path.home() / ".factory" / "mcp.json"


def devin_config_path() -> Path:
    """The mcp_config.json Devin CLI reads (~/.config/devin/mcp_config.json or %APPDATA%\\devin\\mcp_config.json)."""
    if DEVIN_CONFIG_PATH is not None:
        return DEVIN_CONFIG_PATH
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata).expanduser() if appdata else Path.home() / "AppData" / "Roaming"
        return base / "devin" / "mcp_config.json"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "devin" / "mcp_config.json"


SYNC_SUPPORTED_AGENTS = {"gemini", "agent", "codex", "opencode", "droid", "devin"}


@dataclass
class SyncResult:
    server_name: str
    ok: bool
    message: str


@dataclass(frozen=True)
class AgentMCPSupport:
    agent_id: str
    mechanism: str  # "per-run" | "sync" | "none"
    guidance: str


CANONICAL_MCP_SUPPORT: dict[str, AgentMCPSupport] = {
    "claude": AgentMCPSupport(
        agent_id="claude",
        mechanism="per-run",
        guidance="Automatic on every `secfoo run` (--mcp-config, scoped to invocation; global config untouched)",
    ),
    "agent": AgentMCPSupport(
        agent_id="agent",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent agent` once to register persistently in ~/.cursor/mcp.json",
    ),
    "gemini": AgentMCPSupport(
        agent_id="gemini",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent gemini` once to register persistently via `gemini mcp add`",
    ),
    "codex": AgentMCPSupport(
        agent_id="codex",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent codex` once to register persistently in $CODEX_HOME/config.toml (default ~/.codex/config.toml)",
    ),
    "copilot": AgentMCPSupport(
        agent_id="copilot",
        mechanism="per-run",
        guidance="Automatic on every `secfoo run` (--additional-mcp-config @file, scoped to invocation; global config untouched)",
    ),
    "opencode": AgentMCPSupport(
        agent_id="opencode",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent opencode` once to register persistently in ~/.config/opencode/opencode.json",
    ),
    "droid": AgentMCPSupport(
        agent_id="droid",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent droid` once to register persistently in ~/.factory/mcp.json",
    ),
    "devin": AgentMCPSupport(
        agent_id="devin",
        mechanism="sync",
        guidance="Run `secfoo mcp sync --agent devin` once to register persistently in ~/.config/devin/mcp_config.json",
    ),
    "agy": AgentMCPSupport(
        agent_id="agy",
        mechanism="none",
        guidance="agy 1.5.3 exposes an 'agy mcp' subcommand, but secfoo does not yet automate syncing with agy",
    ),
    "api": AgentMCPSupport(
        agent_id="api",
        mechanism="none",
        guidance="API adapter invokes LLMs directly without a CLI agent or MCP client",
    ),
}


def format_mcp_support_text() -> str:
    """Returns a readable summary of MCP support across all agents."""
    lines = []
    for agent_id in sorted(CANONICAL_MCP_SUPPORT):
        support = CANONICAL_MCP_SUPPORT[agent_id]
        lines.append(f"- {agent_id} ({support.mechanism}): {support.guidance}")
    return "\n".join(lines)


def effective_servers(configured: list[MCPServerConfig]) -> list[MCPServerConfig]:
    """The user's own [[mcp_servers]] plus the default secfoo-memory
    server when memory is on (memory.memory_server). A user-defined server
    with the same name wins -- that is how a self-hosted enterprise memory
    service, or a staging URL, replaces the default."""
    from secfoo import memory

    servers = list(configured)
    default = memory.memory_server()
    if default is not None and all(server.name != default.name for server in servers):
        servers.append(default)
    return servers


def _server_to_standard_shape(server: MCPServerConfig) -> dict:
    """The de facto standard mcpServers entry shape shared by Claude Code,
    VS Code, and Cursor's own config files."""
    if server.command:
        entry: dict = {"command": server.command, "args": list(server.args)}
        if server.env:
            entry["env"] = dict(server.env)
        return entry
    entry = {"type": server.transport, "url": server.url}
    if server.headers:
        entry["headers"] = dict(server.headers)
    return entry


# ---------- claude: ephemeral, per-invocation ----------


def write_claude_mcp_config(servers: list[MCPServerConfig]) -> Path | None:
    """Writes ~/.secfoo/claude-mcp-config.json from the configured servers,
    for use with `claude --mcp-config <path>`. Returns None (and writes
    nothing) if no servers are configured, so the adapter can skip the flag
    entirely.
    """
    if not servers:
        return None
    payload = {"mcpServers": {s.name: _server_to_standard_shape(s) for s in servers}}
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    # Header values (the secfoo-memory bearer key, or any user server's
    # auth header) are secrets -- same 0600 as cloud.toml/memory.toml.
    write_private_text(CLAUDE_MCP_CONFIG_PATH, json.dumps(payload, indent=2))
    return CLAUDE_MCP_CONFIG_PATH


# ---------- copilot: ephemeral, per-invocation ----------


def _server_to_copilot_shape(server: MCPServerConfig) -> dict:
    """GitHub Copilot CLI `--additional-mcp-config` entry shape."""
    entry = _server_to_standard_shape(server)
    if server.command and "type" not in entry:
        entry["type"] = "stdio"
    entry["tools"] = ["*"]
    return entry


def write_copilot_mcp_config(servers: list[MCPServerConfig]) -> Path | None:
    """Writes ~/.secfoo/copilot-mcp-config.json for `copilot --additional-mcp-config @<path>`."""
    if not servers:
        return None
    payload = {"mcpServers": {s.name: _server_to_copilot_shape(s) for s in servers}}
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    write_private_text(COPILOT_MCP_CONFIG_PATH, json.dumps(payload, indent=2))
    return COPILOT_MCP_CONFIG_PATH


# ---------- gemini: persistent, via `gemini mcp add` ----------

_GEMINI_LIST_NAME_RE = re.compile(r"^[^\sA-Za-z0-9]*\s*([^\s:]+):")


def _run_cli(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    """subprocess.run, launching exactly the binary shutil.which found.
    Popen ignores PATHEXT on Windows, so a bare "gemini" never finds npm's
    `gemini.cmd` shim and raises FileNotFoundError even when the CLI is
    installed (same fix as BaseAdapter.run)."""
    resolved = shutil.which(cmd[0]) or cmd[0]
    return subprocess.run([resolved, *cmd[1:]], capture_output=True, text=True, timeout=30, check=False)


def _gemini_existing_names() -> set[str]:
    proc = _run_cli(["gemini", "mcp", "list"])
    names = set()
    for line in proc.stdout.splitlines():
        match = _GEMINI_LIST_NAME_RE.match(line.strip())
        if match:
            names.add(match.group(1))
    return names


def _gemini_add_command(server: MCPServerConfig) -> list[str]:
    target = server.url if server.url else server.command
    cmd = ["gemini", "mcp", "add", "--scope", "user", server.name, target]
    if server.command:
        cmd += list(server.args)
    if server.transport != "stdio":
        cmd += ["-t", server.transport]
    for key, value in server.env.items():
        cmd += ["-e", f"{key}={value}"]
    for key, value in server.headers.items():
        cmd += ["-H", f"{key}: {value}"]
    return cmd


def sync_gemini(servers: list[MCPServerConfig]) -> list[SyncResult]:
    if shutil.which("gemini") is None:
        return [SyncResult("*", False, "gemini isn't installed (not found on PATH)")]
    existing = _gemini_existing_names()
    results = []
    for server in servers:
        if server.name in existing:
            results.append(SyncResult(server.name, True, "already configured, skipped"))
            continue
        proc = _run_cli(_gemini_add_command(server))
        if proc.returncode == 0:
            results.append(SyncResult(server.name, True, "added"))
        else:
            results.append(SyncResult(server.name, False, proc.stderr.strip() or proc.stdout.strip()))
    return results


# ---------- agent (Cursor): persistent, via ~/.cursor/mcp.json merge ----------


def sync_cursor(servers: list[MCPServerConfig]) -> list[SyncResult]:
    if shutil.which("agent") is None:
        return [SyncResult("*", False, "agent isn't installed (not found on PATH)")]
    CURSOR_MCP_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    root: dict = {}
    existing: dict = {}
    if CURSOR_MCP_CONFIG_PATH.exists():
        try:
            root = json.loads(CURSOR_MCP_CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return [SyncResult("*", False, f"{CURSOR_MCP_CONFIG_PATH} is not valid JSON: {exc}")]
        if not isinstance(root, dict):
            return [SyncResult("*", False, f"{CURSOR_MCP_CONFIG_PATH} is not a JSON object")]
        mcp_servers = root.get("mcpServers", {})
        if not isinstance(mcp_servers, dict):
            return [SyncResult("*", False, f"{CURSOR_MCP_CONFIG_PATH} has a non-object mcpServers value")]
        existing = mcp_servers

    results = []
    newly_added: list[str] = []
    for server in servers:
        if server.name in existing:
            results.append(SyncResult(server.name, True, "already configured, skipped"))
            continue
        existing[server.name] = _server_to_standard_shape(server)
        newly_added.append(server.name)
        results.append(SyncResult(server.name, True, f"added to {CURSOR_MCP_CONFIG_PATH}"))

    if newly_added:
        root["mcpServers"] = existing
        # Same 0600 as claude-mcp-config.json: env and header values are secrets.
        write_private_text(CURSOR_MCP_CONFIG_PATH, json.dumps(root, indent=2))
        for name in newly_added:
            proc = _run_cli(["agent", "mcp", "enable", name])
            if proc.returncode != 0:
                for result in results:
                    if result.server_name == name:
                        result.ok = False
                        result.message += f" (enable failed: {proc.stderr.strip()})"
    elif os.name == "posix":
        # Nothing new to write, but an older secfoo may have left our
        # servers' secrets in a 0644 file: tighten it on this re-run too.
        try:
            CURSOR_MCP_CONFIG_PATH.chmod(0o600)
        except OSError:
            pass  # e.g. not our file; the sync itself still succeeded
    return results


# ---------- codex: persistent, via ~/.codex/config.toml merge ----------


def sync_codex(servers: list[MCPServerConfig]) -> list[SyncResult]:
    if shutil.which("codex") is None:
        return [SyncResult("*", False, "codex isn't installed (not found on PATH)")]

    config_path = codex_config_path()
    doc = tomlkit.document()
    if config_path.exists():
        try:
            content = config_path.read_text(encoding="utf-8")
            parsed = tomlkit.parse(content)
        except (TOMLKitError, OSError) as exc:
            return [SyncResult("*", False, f"{config_path} is not valid TOML: {exc}")]
        if not isinstance(parsed, dict):
            return [SyncResult("*", False, f"{config_path} is not a TOML table")]
        doc = parsed

    mcp_servers = doc.get("mcp_servers")
    if mcp_servers is None:
        # A super table writes only [mcp_servers.<name>] headers, not an
        # empty [mcp_servers] above them.
        mcp_servers = tomlkit.table(is_super_table=True)
        doc["mcp_servers"] = mcp_servers
    elif isinstance(mcp_servers, tomlkit.items.InlineTable):
        return [
            SyncResult(
                "*",
                False,
                f"{config_path} defines mcp_servers as an inline table; rewrite it as "
                "[mcp_servers.<name>] tables and run sync again",
            )
        ]
    elif not isinstance(mcp_servers, dict):
        return [SyncResult("*", False, f"{config_path} has a non-table mcp_servers entry")]

    results = []
    newly_added: list[str] = []
    for server in servers:
        if server.name in mcp_servers:
            results.append(SyncResult(server.name, True, "already configured, skipped"))
            continue

        if server.command:
            server_tbl = tomlkit.table()
            server_tbl["command"] = server.command
            server_tbl["args"] = list(server.args)
            if server.env:
                env_tbl = tomlkit.table()
                for k, v in server.env.items():
                    env_tbl[k] = v
                server_tbl["env"] = env_tbl
            mcp_servers[server.name] = server_tbl
            newly_added.append(server.name)
            results.append(SyncResult(server.name, True, f"added to {config_path}"))
        elif server.url:
            if server.transport == "sse":
                results.append(
                    SyncResult(
                        server.name,
                        False,
                        "Codex does not support SSE transport for remote MCP servers (only streamable-HTTP is supported)",
                    )
                )
                continue
            server_tbl = tomlkit.table()
            server_tbl["url"] = server.url
            if server.headers:
                headers_tbl = tomlkit.table()
                for k, v in server.headers.items():
                    headers_tbl[k] = v
                server_tbl["http_headers"] = headers_tbl
            mcp_servers[server.name] = server_tbl
            newly_added.append(server.name)
            results.append(SyncResult(server.name, True, f"added to {config_path}"))
        else:
            results.append(SyncResult(server.name, False, "server must define either 'command' or 'url'"))

    if newly_added:
        write_private_text(config_path, tomlkit.dumps(doc))
    elif os.name == "posix" and config_path.exists():
        try:
            config_path.resolve().chmod(0o600)
        except OSError as exc:  # e.g. not our file; the sync itself still succeeded
            logger.debug("could not tighten permissions on %s: %s", config_path, exc)
    return results


# ---------- opencode: persistent, via opencode.json merge ----------


def _server_to_opencode_shape(server: MCPServerConfig) -> dict:
    """OpenCode `mcp.servers.<name>` entry shape (verified against opencode v2.2.5)."""
    if server.command:
        entry: dict = {"type": "local", "command": [server.command, *server.args]}
        if server.env:
            entry["environment"] = dict(server.env)
        return entry
    entry = {"type": "remote", "url": server.url}
    if server.headers:
        entry["headers"] = dict(server.headers)
    return entry


def sync_opencode(servers: list[MCPServerConfig]) -> list[SyncResult]:
    if shutil.which("opencode") is None:
        return [SyncResult("*", False, "opencode isn't installed (not found on PATH)")]

    config_path = opencode_config_path()
    root: dict = {}
    if config_path.exists():
        try:
            parsed = json.loads(config_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            return [SyncResult("*", False, f"{config_path} is not valid JSON: {exc}")]
        if not isinstance(parsed, dict):
            return [SyncResult("*", False, f"{config_path} is not a JSON object")]
        root = parsed

    mcp_section = root.get("mcp")
    if mcp_section is None:
        mcp_section = {}
        root["mcp"] = mcp_section
    elif not isinstance(mcp_section, dict):
        return [SyncResult("*", False, f"{config_path} has a non-object mcp entry")]

    existing = mcp_section.get("servers")
    if existing is None:
        existing = {}
        mcp_section["servers"] = existing
    elif not isinstance(existing, dict):
        return [SyncResult("*", False, f"{config_path} has a non-object mcp.servers entry")]

    results = []
    newly_added = False
    for server in servers:
        if server.name in existing:
            results.append(SyncResult(server.name, True, "already configured, skipped"))
            continue
        if not server.command and not server.url:
            results.append(SyncResult(server.name, False, "server must define either 'command' or 'url'"))
            continue
        existing[server.name] = _server_to_opencode_shape(server)
        newly_added = True
        results.append(SyncResult(server.name, True, f"added to {config_path}"))

    if newly_added:
        write_private_text(config_path, json.dumps(root, indent=2))
    elif os.name == "posix" and config_path.exists():
        try:
            config_path.resolve().chmod(0o600)
        except OSError as exc:
            logger.debug("could not tighten permissions on %s: %s", config_path, exc)
    return results


def _sync_json_mcp_servers(
    binary: str,
    config_path: Path,
    servers: list[MCPServerConfig],
    shape_fn,
) -> list[SyncResult]:
    """Merge `servers` into a JSON `{mcpServers: {...}}` config file with 0600 permissions."""
    if shutil.which(binary) is None:
        return [SyncResult("*", False, f"{binary} isn't installed (not found on PATH)")]

    root: dict = {}
    if config_path.exists():
        try:
            parsed = json.loads(config_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            return [SyncResult("*", False, f"{config_path} is not valid JSON: {exc}")]
        if not isinstance(parsed, dict):
            return [SyncResult("*", False, f"{config_path} is not a JSON object")]
        root = parsed

    existing = root.get("mcpServers")
    if existing is None:
        existing = {}
        root["mcpServers"] = existing
    elif not isinstance(existing, dict):
        return [SyncResult("*", False, f"{config_path} has a non-object mcpServers entry")]

    results = []
    newly_added = False
    for server in servers:
        if server.name in existing:
            results.append(SyncResult(server.name, True, "already configured, skipped"))
            continue
        if not server.command and not server.url:
            results.append(SyncResult(server.name, False, "server must define either 'command' or 'url'"))
            continue
        existing[server.name] = shape_fn(server)
        newly_added = True
        results.append(SyncResult(server.name, True, f"added to {config_path}"))

    if newly_added:
        write_private_text(config_path, json.dumps(root, indent=2))
    elif os.name == "posix" and config_path.exists():
        try:
            config_path.resolve().chmod(0o600)
        except OSError as exc:
            logger.debug("could not tighten permissions on %s: %s", config_path, exc)
    return results


# ---------- droid: persistent, via ~/.factory/mcp.json merge ----------


def _server_to_droid_shape(server: MCPServerConfig) -> dict:
    """Factory Droid `~/.factory/mcp.json` entry shape."""
    entry = _server_to_standard_shape(server)
    if server.command and "type" not in entry:
        entry["type"] = "stdio"
    entry["disabled"] = False
    return entry


def sync_droid(servers: list[MCPServerConfig]) -> list[SyncResult]:
    return _sync_json_mcp_servers("droid", droid_config_path(), servers, _server_to_droid_shape)


# ---------- devin: persistent, via mcp_config.json merge ----------


def sync_devin(servers: list[MCPServerConfig]) -> list[SyncResult]:
    return _sync_json_mcp_servers("devin", devin_config_path(), servers, _server_to_standard_shape)


def sync(agent_id: str, servers: list[MCPServerConfig]) -> list[SyncResult]:
    if agent_id == "gemini":
        return sync_gemini(servers)
    if agent_id == "agent":
        return sync_cursor(servers)
    if agent_id == "codex":
        return sync_codex(servers)
    if agent_id == "opencode":
        return sync_opencode(servers)
    if agent_id == "droid":
        return sync_droid(servers)
    if agent_id == "devin":
        return sync_devin(servers)
    raise ValueError(
        f"secfoo mcp sync isn't supported for {agent_id!r}.\n\n"
        f"Agent MCP support:\n\n"
        f"{format_mcp_support_text()}"
    )
