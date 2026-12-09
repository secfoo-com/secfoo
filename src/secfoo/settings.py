"""Loads ~/.secfoo/config.toml: user-configurable defaults and MCP servers.

This is the one place users define MCP servers (e.g. an Atlassian/Confluence
connector) so they don't have to hand-wire each agent CLI separately. How
that config actually reaches each agent varies by what the CLI supports --
see secfoo/mcp.py for the per-agent mechanics.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from secfoo.config import STORE_DIR, write_private_text

CONFIG_PATH = STORE_DIR / "config.toml"


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class MCPServerConfig:
    name: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    transport: str = "stdio"  # stdio | sse | http
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    # Documentation hostnames this server can read, e.g. a self-hosted Confluence or Jira; not the server's own `url`
    hosts: list[str] = field(default_factory=list)
    # Tools the `api` agent may call on this server (#123). Empty = only the
    # tools the server annotates `readOnlyHint: true`; set = exactly these.
    tools: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if bool(self.command) == bool(self.url):
            raise ConfigError(
                f"mcp_servers.{self.name}: set exactly one of `command` (stdio) or `url` (sse/http)"
            )


@dataclass(frozen=True)
class Defaults:
    agent: str | None = None
    depth: str | None = None
    timeout: int | None = None
    # Additive on top of the renderer's built-in exclusions, never a
    # replacement -- see renderer._exclude_section.
    exclude: list[str] = field(default_factory=list)
    # CI gates, overridable per run by `secfoo run --fail-on / --max-cost`.
    # fail_on: lowest severity that fails the run (critical|high|medium|low).
    # max_cost_usd: fail the run when the summed reported spend exceeds this.
    fail_on: str | None = None
    max_cost_usd: float | None = None
    # Documentation sources read on every run: https:// URLs or local files
    # and folders (#125). Merged with --context; see context_sources.py.
    context: list[str] = field(default_factory=list)


VALID_FAIL_ON = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class SecfooConfig:
    defaults: Defaults
    mcp_servers: list[MCPServerConfig]
    # [memory] enabled -- whether the secfoo-memory MCP server is wired in
    # once a memory key exists (secfoo memory signup/login). On by default;
    # without a key there is nothing to wire in either way.
    memory_enabled: bool = True
    agent_models: dict[str, str] = field(default_factory=dict)
    skill_models: dict[str, str] = field(default_factory=dict)
    agent_skill_models: dict[tuple[str, str], str] = field(default_factory=dict)
    # [agents.<id>].max_input_tokens -- pre-flight prompt-size cap (#32).
    agent_max_input_tokens: dict[str, int] = field(default_factory=dict)
    # [agents.<id>].tool_call_budget -- MCP tool calls per run; only the
    # `api` agent runs its own tool loop and reads it (#123). 0 = no tools.
    agent_tool_call_budget: dict[str, int] = field(default_factory=dict)
    # [skills] paths -- extra folders of custom skill definitions (#79).
    skill_paths: list[str] = field(default_factory=list)
    # [runtime] alert_webhook -- optional webhook URL for runtime alerts (#72).
    runtime_alert_webhook: str | None = None


MCP_TRANSPORTS = ("stdio", "sse", "http")


def _check_mcp_types(name: str, raw: dict) -> dict:
    """These values end up in a subprocess argument list (`claude mcp add`,
    `gemini mcp add`) or an agent's JSON config, where a number or a nested
    table crashed with TypeError instead of naming the bad key (#121).

    Returns `raw` with the shapes that have always worked normalised rather
    than rejected: a blank `command`/`url` is unset, scalar `env`/`headers`
    values (`PORT = 8080`, `DEBUG = true`) become strings. Only values that
    used to crash raise ConfigError."""
    raw = dict(raw)
    for key in ("command", "url"):
        value = raw.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ConfigError(f"mcp_servers.{name}.{key} must be a string")
        if not value.strip():
            raw[key] = None
    args = raw.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ConfigError(f"mcp_servers.{name}.args must be an array of strings")
    for key in ("env", "headers"):
        table = raw.get(key, {})
        if not isinstance(table, dict):
            raise ConfigError(f"mcp_servers.{name}.{key} must be a table")
        normalised = {}
        for k, v in table.items():
            if isinstance(v, bool):
                normalised[k] = "true" if v else "false"
            elif isinstance(v, (str, int, float)):
                normalised[k] = str(v)
            else:
                raise ConfigError(f"mcp_servers.{name}.{key}.{k} must be a string, number or boolean")
        raw[key] = normalised
    transport = raw.get("transport", "stdio")
    if not isinstance(transport, str) or not transport.strip():
        raise ConfigError(f"mcp_servers.{name}.transport must be a non-empty string, e.g. {', '.join(MCP_TRANSPORTS)}")
    return raw


def _parse_mcp_server(name: str, raw: dict) -> MCPServerConfig:
    raw = _check_mcp_types(name, raw)
    hosts_raw = raw.get("hosts", [])
    if not isinstance(hosts_raw, list) or not all(isinstance(h, str) for h in hosts_raw):
        raise ConfigError(f"mcp_servers.{name}.hosts must be an array of strings")

    hosts: list[str] = []
    seen_hosts: set[str] = set()
    for h in hosts_raw:
        cleaned = h.strip().lower()
        if not cleaned:
            raise ConfigError(f"mcp_servers.{name}.hosts contains an empty host entry")
        if any(ch in cleaned for ch in ("/", ":", "@")) or any(ch.isspace() for ch in cleaned):
            raise ConfigError(
                f"mcp_servers.{name}.hosts entry {h!r} contains invalid characters ('/', ':', '@', or whitespace)"
            )
        test_part = cleaned.removeprefix("*.")
        if not test_part or "*" in test_part:
            raise ConfigError(f"mcp_servers.{name}.hosts invalid pattern {h!r}")

        if cleaned not in seen_hosts:
            seen_hosts.add(cleaned)
            hosts.append(cleaned)

    tools_raw = raw.get("tools", [])
    if not isinstance(tools_raw, list) or not all(isinstance(t, str) and t.strip() for t in tools_raw):
        raise ConfigError(f"mcp_servers.{name}.tools must be an array of tool names")

    try:
        return MCPServerConfig(
            name=name,
            command=raw.get("command"),
            args=list(raw.get("args", [])),
            url=raw.get("url"),
            transport=raw.get("transport", "stdio"),
            env=dict(raw.get("env", {})),
            headers=dict(raw.get("headers", {})),
            hosts=hosts,
            tools=[t.strip() for t in tools_raw],
        )
    except ConfigError:
        raise
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"mcp_servers.{name}: {exc}") from exc


def load_config(path: Path | None = None) -> SecfooConfig:
    path = path or CONFIG_PATH
    if not path.exists():
        return SecfooConfig(defaults=Defaults(), mcp_servers=[])

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path}: not valid UTF-8 (byte {exc.start})") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc

    # Every section is checked for its shape before it's read: valid TOML
    # like `defaults = 1` used to escape as AttributeError (#121).
    defaults_raw = data.get("defaults", {})
    if not isinstance(defaults_raw, dict):
        raise ConfigError("[defaults] must be a table")
    exclude_raw = defaults_raw.get("exclude", [])
    if not isinstance(exclude_raw, list) or not all(isinstance(p, str) for p in exclude_raw):
        raise ConfigError("defaults.exclude must be an array of strings")
    fail_on = defaults_raw.get("fail_on")
    if fail_on is not None and fail_on not in VALID_FAIL_ON:
        raise ConfigError(f"defaults.fail_on must be one of {', '.join(VALID_FAIL_ON)}, got {fail_on!r}")
    max_cost_usd = defaults_raw.get("max_cost_usd")
    if max_cost_usd is not None:
        if isinstance(max_cost_usd, bool) or not isinstance(max_cost_usd, (int, float)) or max_cost_usd <= 0:
            raise ConfigError("defaults.max_cost_usd must be a positive number")
        max_cost_usd = float(max_cost_usd)
    for key in ("agent", "depth"):
        value = defaults_raw.get(key)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ConfigError(f"defaults.{key} must be a non-empty string")
    timeout = defaults_raw.get("timeout")
    # A whole-number float (`timeout = 1800.0`) has always worked; keep it.
    if isinstance(timeout, float) and timeout.is_integer():
        timeout = int(timeout)
        defaults_raw = {**defaults_raw, "timeout": timeout}
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0):
        raise ConfigError("defaults.timeout must be a positive integer (seconds)")
    context_raw = defaults_raw.get("context", [])
    if not isinstance(context_raw, list) or not all(isinstance(c, str) and c.strip() for c in context_raw):
        raise ConfigError("defaults.context must be an array of non-empty strings")
    defaults = Defaults(
        agent=defaults_raw.get("agent"),
        depth=defaults_raw.get("depth"),
        timeout=defaults_raw.get("timeout"),
        exclude=list(exclude_raw),
        fail_on=fail_on,
        max_cost_usd=max_cost_usd,
        context=list(context_raw),
    )

    agents_raw = data.get("agents", {})
    if not isinstance(agents_raw, dict):
        raise ConfigError("[agents] must be a table")
    agent_models = {}
    agent_skill_models: dict[tuple[str, str], str] = {}
    agent_max_input_tokens = {}
    agent_tool_call_budget = {}
    for agent_id, options in agents_raw.items():
        if not isinstance(options, dict):
            raise ConfigError(f"agents.{agent_id} must be a table")
        model = options.get("model")
        if model is not None:
            if not isinstance(model, str) or not model.strip():
                raise ConfigError(f"agents.{agent_id}.model must be a non-empty string")
            agent_models[agent_id] = model
        max_input_tokens = options.get("max_input_tokens")
        if max_input_tokens is not None:
            if isinstance(max_input_tokens, bool) or not isinstance(max_input_tokens, int) or max_input_tokens <= 0:
                raise ConfigError(f"agents.{agent_id}.max_input_tokens must be a positive integer")
            agent_max_input_tokens[agent_id] = max_input_tokens
        agent_skills_raw = options.get("skills")
        if agent_skills_raw is not None:
            if not isinstance(agent_skills_raw, dict):
                raise ConfigError(f"agents.{agent_id}.skills must be a table")
            for skill_id, skill_opts in agent_skills_raw.items():
                if not isinstance(skill_opts, dict):
                    raise ConfigError(f"agents.{agent_id}.skills.{skill_id} must be a table")
                s_model = skill_opts.get("model")
                if s_model is not None:
                    if not isinstance(s_model, str) or not s_model.strip():
                        raise ConfigError(f"agents.{agent_id}.skills.{skill_id}.model must be a non-empty string")
                    agent_skill_models[(agent_id, skill_id)] = s_model
        tool_call_budget = options.get("tool_call_budget")
        if tool_call_budget is not None:
            if isinstance(tool_call_budget, bool) or not isinstance(tool_call_budget, int) or tool_call_budget < 0:
                raise ConfigError(f"agents.{agent_id}.tool_call_budget must be a non-negative integer")
            agent_tool_call_budget[agent_id] = tool_call_budget

    servers = []
    seen_names: set[str] = set()
    servers_raw = data.get("mcp_servers", [])
    if not isinstance(servers_raw, list) or not all(isinstance(entry, dict) for entry in servers_raw):
        raise ConfigError("mcp_servers must be an array of tables ([[mcp_servers]])")
    for entry in servers_raw:
        name = entry.get("name")
        if not name:
            raise ConfigError("mcp_servers entry missing required `name` field")
        if not isinstance(name, str):
            raise ConfigError(f"mcp_servers: name must be a string, got {name!r}")
        if name in seen_names:
            raise ConfigError(f"mcp_servers: duplicate server name {name!r}")
        seen_names.add(name)
        servers.append(_parse_mcp_server(name, entry))

    skills_raw = data.get("skills", {})
    if not isinstance(skills_raw, dict):
        raise ConfigError("[skills] must be a table")
    skill_paths = skills_raw.get("paths", [])
    if not isinstance(skill_paths, list) or not all(isinstance(p, str) and p.strip() for p in skill_paths):
        raise ConfigError("skills.paths must be an array of folder paths")
    skill_models: dict[str, str] = {}
    for key, value in skills_raw.items():
        if key == "paths":
            continue
        if not isinstance(value, dict):
            raise ConfigError(f"skills.{key} must be a table")
        s_model = value.get("model")
        if s_model is not None:
            if not isinstance(s_model, str) or not s_model.strip():
                raise ConfigError(f"skills.{key}.model must be a non-empty string")
            skill_models[key] = s_model

    memory_raw = data.get("memory", {})
    if not isinstance(memory_raw, dict):
        raise ConfigError("[memory] must be a table")
    memory_enabled = memory_raw.get("enabled", True)
    if not isinstance(memory_enabled, bool):
        raise ConfigError("memory.enabled must be true or false")

    runtime_raw = data.get("runtime", {})
    if not isinstance(runtime_raw, dict):
        raise ConfigError("[runtime] must be a table")
    alert_webhook = runtime_raw.get("alert_webhook")
    if alert_webhook is not None:
        if not isinstance(alert_webhook, str) or not alert_webhook.strip():
            raise ConfigError("runtime.alert_webhook must be a non-empty URL string")
        alert_webhook = alert_webhook.strip()
        if not alert_webhook.startswith(("https://", "http://")):
            raise ConfigError("runtime.alert_webhook must start with https:// or http://")

    return SecfooConfig(
        defaults=defaults,
        mcp_servers=servers,
        memory_enabled=memory_enabled,
        agent_models=agent_models,
        skill_models=skill_models,
        agent_skill_models=agent_skill_models,
        agent_max_input_tokens=agent_max_input_tokens,
        agent_tool_call_budget=agent_tool_call_budget,
        skill_paths=list(skill_paths),
        runtime_alert_webhook=alert_webhook,
    )


def resolve_model(
    config: SecfooConfig,
    *,
    agent_id: str,
    skill_id: str,
    cli_model: str | None = None,
) -> tuple[str | None, str]:
    """Return `(model, source)` in precedence order:
    cli_model > agents.<id>.skills.<skill>.model > skills.<skill>.model > agents.<id>.model > default.
    """
    if cli_model is not None:
        return cli_model, "cli"
    if (agent_id, skill_id) in config.agent_skill_models:
        return config.agent_skill_models[(agent_id, skill_id)], "agent_skill"
    if skill_id in config.skill_models:
        return config.skill_models[skill_id], "skill"
    if agent_id in config.agent_models:
        return config.agent_models[agent_id], "agent"
    return None, "default"


_KEY_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TABLE_HEADER_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
# `[[mcp_servers]]` starts an array-of-tables entry: a key after it belongs to
# that entry, never to the [table] above it.
_ARRAY_TABLE_HEADER_RE = re.compile(r"^\s*\[\[([^\[\]]+)\]\]\s*(?:#.*)?$")
_KV_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
_STRING_LEAVES = frozenset({"model", "agent", "depth", "fail_on"})
_INT_LEAVES = frozenset({"timeout", "max_input_tokens", "tool_call_budget"})
_FLOAT_LEAVES = frozenset({"max_cost_usd"})
_BOOL_LEAVES = frozenset({"enabled"})


def _parse_dotted_key(key: str) -> tuple[list[str], str]:
    parts = [p.strip() for p in key.split(".")]
    if len(parts) < 2 or any(not _KEY_SEGMENT_RE.match(p) for p in parts):
        raise ConfigError(
            f"Invalid config key {key!r}; expected dotted path like 'agents.claude.model' or 'skills.sast.model'"
        )
    return parts[:-1], parts[-1]


def _format_toml_value(leaf: str, raw_value: str) -> str:
    if leaf in _STRING_LEAVES:
        return json.dumps(raw_value)
    if leaf in _INT_LEAVES:
        try:
            return str(int(raw_value))
        except ValueError as exc:
            raise ConfigError(f"{leaf} must be an integer, got {raw_value!r}") from exc
    if leaf in _FLOAT_LEAVES:
        try:
            return str(float(raw_value))
        except ValueError as exc:
            raise ConfigError(f"{leaf} must be a number, got {raw_value!r}") from exc
    if leaf in _BOOL_LEAVES:
        lower = raw_value.strip().lower()
        if lower in {"true", "false"}:
            return lower
        raise ConfigError(f"{leaf} must be true or false, got {raw_value!r}")
    return json.dumps(raw_value)


def get_config_value(key: str, *, path: Path | None = None) -> object | None:
    """Read one dotted key (e.g. `agents.claude.model`) from config.toml."""
    path = path or CONFIG_PATH
    table_parts, leaf = _parse_dotted_key(key)
    load_config(path)  # ensures file parses and passes validation
    if not path.exists():
        return None
    node: object = tomllib.loads(path.read_text(encoding="utf-8"))
    for part in table_parts:
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node.get(leaf) if isinstance(node, dict) else None


def set_config_value(key: str, value: str, *, path: Path | None = None) -> Path:
    """Set one dotted key in config.toml, preserving comments and validating via load_config."""
    path = path or CONFIG_PATH
    table_parts, leaf = _parse_dotted_key(key)
    table_name = ".".join(table_parts)
    formatted_value = _format_toml_value(leaf, value)
    assignment = f"{leaf} = {formatted_value}"

    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    lines = existing.splitlines()
    out: list[str] = []
    current_table: str | None = None
    found_table = False
    replaced = False

    for line in lines:
        array_match = _ARRAY_TABLE_HEADER_RE.match(line)
        header_match = array_match or _TABLE_HEADER_RE.match(line)
        if header_match:
            if current_table == table_name and not replaced:
                out.append(assignment)
                replaced = True
            name = header_match.group(1).strip()
            current_table = f"[[{name}]]" if array_match else name
            if current_table == table_name:
                found_table = True
            out.append(line)
            continue

        if current_table == table_name:
            kv_match = _KV_LINE_RE.match(line)
            if kv_match and kv_match.group(1) == leaf:
                if not replaced:
                    out.append(assignment)
                    replaced = True
                continue
        out.append(line)

    if not found_table:
        if out and out[-1].strip():
            out.append("")
        out.append(f"[{table_name}]")
        out.append(assignment)
    elif not replaced:
        out.append(assignment)

    updated_text = "\n".join(out) + "\n"
    # Validate before touching the real config file.
    tmp_path = path.with_suffix(".toml.tmp")
    path.parent.mkdir(parents=True, exist_ok=True)
    # config.toml can hold MCP bearer tokens: write it (and the temp copy)
    # 0600, atomically, and through a symlink without replacing it.
    write_private_text(tmp_path, updated_text)
    try:
        load_config(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    write_private_text(path, updated_text)
    return path
