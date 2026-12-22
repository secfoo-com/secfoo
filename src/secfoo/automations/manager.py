"""Configuration manager for `secfoo automations` (#242)."""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secfoo.automations.recipes import Recipe, load_recipes

HOST_CONFIG_PATHS: dict[str, tuple[str, str]] = {
    "claude": (".claude/settings.json", "PreToolUse"),
    "cursor": (".cursor/hooks.json", "beforeShellExecution"),
    "gemini": (".gemini/settings.json", "BeforeTool"),
    "grok-build": (".cursor/hooks.json", "beforeShellExecution"),
    "antigravity": (".agents/hooks.json", "PreToolUse"),
    "copilot": (".github/hooks/secfoo.json", "preToolUse"),
    "kiro": (".kiro/hooks/secfoo.json", "preToolUse"),
    "droid": (".factory/hooks.json", "PreToolUse"),
    "codex": (".codex/hooks.json", "PreToolUse"),
    "opencode": (".opencode/plugins/secfoo.ts", "execute.before"),
    "cline": (".clinerules/hooks/PreToolUse", "PreToolUse"),
    "devin": (".devin/hooks.v1.json", "PreToolUse"),
}


@dataclass(frozen=True)
class AutomationChange:
    recipe_id: str
    host: str
    config_path: Path
    changed: bool
    dry_run: bool
    action: str  # "enabled" | "disabled" | "unchanged"
    note: str = ""


def should_run_debounced(
    key: str,
    *,
    window_seconds: float = 5.0,
    state_dir: Path | None = None,
    now: float | None = None,
) -> bool:
    """Return True if *key* has not fired within *window_seconds* (File Save debounce)."""
    import hashlib
    import time

    ts = time.time() if now is None else now
    if state_dir is None:
        from secfoo import config as config_module

        # Keep debounce stamps in the secfoo store, not the user's project.
        state_dir = config_module.STORE_DIR / "hook-debounce"
    base = state_dir
    base.mkdir(parents=True, exist_ok=True)
    stamp = base / f"{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}.ts"
    if stamp.is_file():
        try:
            prev = float(stamp.read_text(encoding="utf-8").strip())
            if (ts - prev) < window_seconds:
                return False
        except ValueError:
            # Corrupted debounce timestamp; overwrite it below.
            stamp.unlink(missing_ok=True)
    stamp.write_text(str(ts), encoding="utf-8")
    return True


_CLINE_EVENTS = ("PreToolUse", "PostToolUse", "TaskComplete")
_CLINE_MANAGED_MARKER = "# Managed by secfoo automations (--host cline). Do not edit manually."
_CLINE_RECIPES_PREFIX = "# secfoo-recipes: "
_LEGACY_CLINE_RE = re.compile(r"^#!/usr/bin/env sh\nexec secfoo hook ([A-Za-z0-9._-]+) --host cline\s*\Z")


def _read_cline_recipes(text: str) -> list[str] | None:
    """Return managed recipe IDs from a Cline hook script, or None if user-owned."""
    normalized = text.replace("\r\n", "\n")
    lines = normalized.splitlines()
    if _CLINE_MANAGED_MARKER in lines:
        for line in lines:
            if line.startswith(_CLINE_RECIPES_PREFIX):
                raw = line[len(_CLINE_RECIPES_PREFIX) :].strip()
                try:
                    loaded = json.loads(raw)
                except json.JSONDecodeError:
                    loaded = None
                if isinstance(loaded, list):
                    recipes = [item for item in loaded if isinstance(item, str) and item]
                    return list(dict.fromkeys(recipes))
        fallback: list[str] = []
        for line in lines:
            try:
                tokens = shlex.split(line)
            except ValueError:
                continue
            if len(tokens) >= 6 and tokens[:3] == ["run_recipe", "secfoo", "hook"] and tokens[4:6] == ["--host", "cline"]:
                fallback.append(tokens[3])
        return list(dict.fromkeys(fallback))

    match = _LEGACY_CLINE_RE.fullmatch(normalized)
    if match:
        return [match.group(1)]
    return None


def _render_cline_hook(recipe_ids: list[str]) -> str:
    """Render a POSIX sh Cline hook script that runs *recipe_ids* sequentially."""
    lines = [
        "#!/usr/bin/env sh",
        _CLINE_MANAGED_MARKER,
        f"{_CLINE_RECIPES_PREFIX}{json.dumps(recipe_ids)}",
        "payload=$(cat)",
        'last_out=""',
        "",
        "run_recipe() {",
        '  out=$(printf \'%s\' "$payload" | "$@")',
        "  rc=$?",
        '  if [ "$rc" -ne 0 ]; then',
        '    printf \'%s\\n\' "$out"',
        '    exit "$rc"',
        "  fi",
        '  case "$out" in',
        '    *\'"cancel": true\'*|*\'"cancel":true\'*)',
        '      printf \'%s\\n\' "$out"',
        "      exit 0",
        "      ;;",
        '    *\'"contextModification"\'*)',
        "      last_out=$out",
        "      ;;",
        "    *)",
        '      if [ -z "$last_out" ] && [ -n "$out" ]; then',
        "        last_out=$out",
        "      fi",
        "      ;;",
        "  esac",
        "}",
        "",
    ]
    for rid in recipe_ids:
        lines.append(f"run_recipe secfoo hook {shlex.quote(rid)} --host cline")
    lines.extend(
        [
            "",
            'if [ -n "$last_out" ]; then',
            '  printf \'%s\\n\' "$last_out"',
            "else",
            '  printf \'{"cancel": false}\\n\'',
            "fi",
            "",
        ]
    )
    return "\n".join(lines)


def _write_cline_hook(cfg_path: Path, recipe_ids: list[str]) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(_render_cline_hook(recipe_ids), encoding="utf-8", newline="\n")
    cfg_path.chmod(0o755)


def _enable_cline(
    recipe_id: str,
    recipe: Recipe,
    *,
    project_dir: Path,
    scope: str,
    home_dir: Path | None,
    dry_run: bool,
) -> AutomationChange:
    event_name = "PostToolUse" if "post_edit" in recipe.events else ("TaskComplete" if "stop" in recipe.events else "PreToolUse")
    cfg_path = _cline_hooks_dir(project_dir, scope, home_dir) / event_name
    cmd = _hook_command(recipe_id, "cline")
    if cfg_path.is_file():
        existing = cfg_path.read_text(encoding="utf-8", errors="replace")
        current = _read_cline_recipes(existing)
        if current is None:
            if cmd in existing:
                return AutomationChange(recipe_id, "cline", cfg_path, False, dry_run, "unchanged")
            # Cline runs one script per event: never overwrite a hook the user wrote.
            return AutomationChange(
                recipe_id,
                "cline",
                cfg_path,
                False,
                dry_run,
                "skipped",
                note=f"{cfg_path} already exists and is not a secfoo hook; add `{cmd}` to it yourself.",
            )
        if recipe_id in current:
            return AutomationChange(recipe_id, "cline", cfg_path, False, dry_run, "unchanged")
        updated = [*current, recipe_id]
    else:
        updated = [recipe_id]

    if not dry_run:
        _write_cline_hook(cfg_path, updated)
    return AutomationChange(
        recipe_id,
        "cline",
        cfg_path,
        True,
        dry_run,
        "enabled",
        note="Enable hooks in the Cline Hooks tab so this script runs.",
    )


def _kiro_hooks_dir(project_dir: Path, scope: str, home_dir: Path | None) -> Path:
    base = (home_dir if home_dir is not None else Path.home()) if scope == "user" else project_dir
    return base / ".kiro" / "hooks"


def _cline_hooks_dir(project_dir: Path, scope: str, home_dir: Path | None) -> Path:
    if scope == "user":
        return (home_dir if home_dir is not None else Path.home()) / "Documents" / "Cline" / "Hooks"
    return project_dir / ".clinerules" / "hooks"


def _disable_cline(
    recipe_id: str, *, project_dir: Path, scope: str, home_dir: Path | None, dry_run: bool
) -> AutomationChange:
    cline_dir = _cline_hooks_dir(project_dir, scope, home_dir)
    candidates = [cline_dir / event for event in _CLINE_EVENTS]
    for path in candidates:
        if not path.is_file():
            continue
        current = _read_cline_recipes(path.read_text(encoding="utf-8", errors="replace"))
        # Only update or remove a secfoo-managed hook, never a user's own script.
        if current is None or recipe_id not in current:
            continue
        remaining = [rid for rid in current if rid != recipe_id]
        if not dry_run:
            if remaining:
                _write_cline_hook(path, remaining)
            else:
                path.unlink()
        return AutomationChange(recipe_id, "cline", path, True, dry_run, "disabled")
    return AutomationChange(recipe_id, "cline", candidates[0], False, dry_run, "unchanged")


def _disable_kiro_or_cline(
    recipe_id: str, host: str, *, project_dir: Path, scope: str, home_dir: Path | None, dry_run: bool
) -> AutomationChange:
    if host == "cline":
        return _disable_cline(recipe_id, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run)
    candidates = [_kiro_hooks_dir(project_dir, scope, home_dir) / f"secfoo-{recipe_id}.json"]
    cmd = _hook_command(recipe_id, host)
    for path in candidates:
        if not path.is_file():
            continue
        # Only remove a file secfoo wrote for this recipe, never a user's own hook.
        if cmd not in path.read_text(encoding="utf-8", errors="replace"):
            continue
        if not dry_run:
            path.unlink()
        return AutomationChange(recipe_id, host, path, True, dry_run, "disabled")
    return AutomationChange(recipe_id, host, candidates[0], False, dry_run, "unchanged")


def _codex_config_path(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        codex_home = os.environ.get("CODEX_HOME")
        if codex_home and home_dir is None:
            return Path(codex_home) / "hooks.json"
        base = home_dir if home_dir is not None else Path.home()
        return base / ".codex" / "hooks.json"
    return project_dir / ".codex" / "hooks.json"


def _normalize_host(host: str) -> str:
    return "antigravity" if host == "agy" else host


def _antigravity_config_path(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        base = home_dir if home_dir is not None else Path.home()
        return base / ".gemini" / "config" / "hooks.json"
    return project_dir / ".agents" / "hooks.json"


def _devin_config_path(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        appdata = os.environ.get("APPDATA")
        if appdata and home_dir is None:
            return Path(appdata) / "devin" / "config.json"
        base = home_dir if home_dir is not None else Path.home()
        return base / ".config" / "devin" / "config.json"
    return project_dir / ".devin" / "hooks.v1.json"


def _claude_already_covers_recipe(project_dir: Path, recipe_id: str) -> bool:
    expected = _hook_command(recipe_id, "claude")
    for rel in (".claude/settings.json", ".claude/settings.local.json"):
        claude_cfg = project_dir / rel
        if not claude_cfg.is_file():
            continue
        raw = claude_cfg.read_text(encoding="utf-8")
        if expected in raw or "secfoo automations hook" in raw:
            return True
    return False


_OPENCODE_PLUGIN_TS = """// Generated by `secfoo automations enable --host opencode` (#250).
import { spawnSync } from "node:child_process";

const RECIPE_MAP: Record<string, string> = __RECIPE_MAP__;

function runSecfooHook(recipe: string, payload: Record<string, unknown>) {
  if (process.env.SECFOO_HOOK_ACTIVE === "1" || Number(process.env.SECFOO_AUTOMATION_DEPTH || "0") > 0) {
    return { action: "allow" };
  }
  const res = spawnSync("secfoo", ["hook", recipe, "--host", "opencode"], {
    input: JSON.stringify(payload),
    encoding: "utf-8",
    shell: false,
  });
  if (!res.stdout) return { action: "allow" };
  try {
    return JSON.parse(res.stdout);
  } catch {
    return { action: "allow" };
  }
}

export const SecfooPlugin = async (ctx: any) => ({
  "tool.execute.before": async (input: any, output: any) => {
    const recipe = RECIPE_MAP.pre_shell;
    if (!recipe) return;
    const directive = runSecfooHook(recipe, { event: "execute.before", tool: input?.tool, args: output?.args });
    if (directive.action === "deny") {
      throw new Error(directive.reason || "Blocked by secfoo");
    }
  },
  "tool.execute.after": async (input: any, output: any) => {
    const recipe = RECIPE_MAP.post_edit;
    if (!recipe) return;
    const directive = runSecfooHook(recipe, { event: "execute.after", tool: input?.tool, args: output?.args });
    if (directive.action === "synthetic" && directive.text && ctx?.session?.synthetic) {
      await ctx.session.synthetic({ text: directive.text });
    }
  },
  "session.idle": async (input: any) => {
    const recipe = RECIPE_MAP.stop;
    if (!recipe) return;
    const directive = runSecfooHook(recipe, { event: "session.idle", sessionID: input?.sessionID });
    if (directive.action === "prompt" && directive.text && ctx?.session?.prompt) {
      await ctx.session.prompt({ sessionID: input?.sessionID, text: directive.text });
    }
  },
});
"""


def _opencode_plugin_path(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        base = home_dir if home_dir is not None else Path.home()
        return base / ".config" / "opencode" / "plugins" / "secfoo.ts"
    return project_dir / ".opencode" / "plugins" / "secfoo.ts"


def _enable_opencode(
    recipe_id: str,
    recipe: Recipe,
    *,
    project_dir: Path,
    scope: str,
    home_dir: Path | None,
    dry_run: bool,
) -> AutomationChange:
    cfg_path = _opencode_plugin_path(project_dir, scope=scope, home_dir=home_dir)
    recipe_map = _read_opencode_recipe_map(cfg_path)
    event_slot = "post_edit" if "post_edit" in recipe.events else ("stop" if "stop" in recipe.events else "pre_shell")
    if recipe_map.get(event_slot) == recipe_id:
        return AutomationChange(recipe_id, "opencode", cfg_path, False, dry_run, "unchanged")
    recipe_map[event_slot] = recipe_id
    if not dry_run:
        _write_opencode_plugin(cfg_path, recipe_map)
    return AutomationChange(recipe_id, "opencode", cfg_path, True, dry_run, "enabled")


def _read_opencode_recipe_map(cfg_path: Path) -> dict[str, str]:
    """The event-slot -> recipe map embedded in a generated plugin ({} if absent or malformed)."""
    if not cfg_path.is_file():
        return {}
    for line in cfg_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("const RECIPE_MAP"):
            # format: const RECIPE_MAP: Record<string, string> = {...};
            raw = line.partition("=")[2].strip().rstrip(";").strip()
            try:
                loaded = json.loads(raw)
            except json.JSONDecodeError:
                # Treat a malformed map as empty so enable re-writes it cleanly.
                return {}
            if isinstance(loaded, dict):
                return {str(k): str(v) for k, v in loaded.items()}
    return {}


def _write_opencode_plugin(cfg_path: Path, recipe_map: dict[str, str]) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(_OPENCODE_PLUGIN_TS.replace("__RECIPE_MAP__", json.dumps(recipe_map)), encoding="utf-8")


def _disable_opencode(
    recipe_id: str, *, project_dir: Path, scope: str, home_dir: Path | None, dry_run: bool
) -> AutomationChange:
    cfg_path = _opencode_plugin_path(project_dir, scope=scope, home_dir=home_dir)
    recipe_map = _read_opencode_recipe_map(cfg_path)
    kept = {slot: rid for slot, rid in recipe_map.items() if rid != recipe_id}
    if not cfg_path.is_file() or kept == recipe_map:
        return AutomationChange(recipe_id, "opencode", cfg_path, False, dry_run, "unchanged")
    if not dry_run:
        # Keep the plugin for the other recipes; remove it once none are left.
        if kept:
            _write_opencode_plugin(cfg_path, kept)
        else:
            cfg_path.unlink()
    return AutomationChange(recipe_id, "opencode", cfg_path, True, dry_run, "disabled")


def _event_key_for_host(host: str, recipe: Recipe) -> str:
    if host in ("claude", "codex", "devin", "droid"):
        if "post_edit" in recipe.events:
            return "PostToolUse"
        if "stop" in recipe.events:
            return "Stop"
        if "session_start" in recipe.events:
            return "SessionStart"
        if "session_end" in recipe.events:
            return "SessionEnd"
        return "PreToolUse"
    if host == "gemini":
        if "post_edit" in recipe.events:
            return "AfterTool"
        if "stop" in recipe.events:
            return "AfterAgent"
        if "session_start" in recipe.events:
            return "SessionStart"
        if "session_end" in recipe.events:
            return "SessionEnd"
        return "BeforeTool"
    if host == "antigravity":
        if "post_edit" in recipe.events:
            return "PostToolUse"
        if "stop" in recipe.events:
            return "Stop"
        if "session_start" in recipe.events:
            return "SessionStart"
        return "PreToolUse"
    elif host == "copilot":
        if "post_edit" in recipe.events:
            return "postToolUse"
        if "stop" in recipe.events:
            return "agentStop"
        if "session_start" in recipe.events:
            return "sessionStart"
        if "session_end" in recipe.events:
            return "sessionEnd"
        return "preToolUse"
    elif host in ("cursor", "grok-build"):
        if "post_edit" in recipe.events:
            return "afterFileEdit"
        if "stop" in recipe.events:
            return "stop"
        return "beforeShellExecution"
    return HOST_CONFIG_PATHS.get(host, (".claude/settings.json", "PreToolUse"))[1]


def _resolve_config_path(
    host: str,
    project_dir: Path,
    scope: str = "project",
    *,
    home_dir: Path | None = None,
) -> Path:
    if host == "claude":
        if scope == "user":
            return (home_dir or Path.home()) / ".claude" / "settings.json"
        if scope == "local":
            return project_dir / ".claude" / "settings.local.json"
        if scope == "project":
            return project_dir / ".claude" / "settings.json"
        raise ValueError(f"Unsupported scope {scope!r} for claude; expected user, project, or local.")
    if host == "droid" and scope == "user":
        return (home_dir if home_dir is not None else Path.home()) / ".factory" / "hooks.json"
    elif host == "devin":
        return _devin_config_path(project_dir, scope=scope, home_dir=home_dir)
    elif host == "gemini":
        base = (home_dir if home_dir is not None else Path.home()) if scope == "user" else project_dir
        return base / ".gemini" / "settings.json"
    if host == "antigravity":
        return _antigravity_config_path(project_dir, scope=scope, home_dir=home_dir)
    elif host == "codex":
        # enable and disable must agree on the user-scope path (~/.codex or $CODEX_HOME).
        return _codex_config_path(project_dir, scope=scope, home_dir=home_dir)
    elif host == "copilot":
        # enable and disable must agree on the user-scope path (~/.copilot or $COPILOT_HOME).
        return _copilot_config_path(project_dir, scope=scope, home_dir=home_dir)
    rel_path, _ = HOST_CONFIG_PATHS[host]
    return project_dir / rel_path


def _copilot_config_path(project_dir: Path, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        copilot_home = os.environ.get("COPILOT_HOME")
        if copilot_home and home_dir is None:
            base = Path(copilot_home).expanduser()
        else:
            base = (home_dir if home_dir is not None else Path.home()) / ".copilot"
        return base / "hooks" / "secfoo.json"
    return project_dir / ".github" / "hooks" / "secfoo.json"


def _hook_command(recipe_id: str, host: str) -> str:
    return f"secfoo hook {recipe_id} --host {host}"


def _is_legacy_copilot_entry(entry: Any, recipe_id: str) -> bool:
    """Copilot entries written before the bash/powershell form (exec/args is CLI-only)."""
    return isinstance(entry, dict) and entry.get("exec") == "secfoo" and entry.get("secfoo_recipe") == recipe_id


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


VALID_SCOPES = ("project", "local", "user")


def _validate_scope(host: str, scope: str) -> None:
    if scope not in VALID_SCOPES:
        raise ValueError(f"Unsupported scope {scope!r}; expected project, local, or user.")
    if scope == "local" and host != "claude":
        raise ValueError(f"Scope 'local' is not supported for host {host!r}; use 'project' or 'user'.")


def enable_recipe(
    recipe_id: str,
    *,
    host: str = "claude",
    project_dir: Path = Path("."),
    scope: str = "project",
    home_dir: Path | None = None,
    dry_run: bool = False,
    user_recipes_dir: Path | None = None,
) -> AutomationChange:
    host = _normalize_host(host)
    recipes = load_recipes(user_dir=user_recipes_dir)
    if recipe_id not in recipes:
        raise ValueError(f"Unknown recipe {recipe_id!r}")
    if host not in HOST_CONFIG_PATHS:
        raise ValueError(f"Unsupported host {host!r}")
    _validate_scope(host, scope)

    recipe = recipes[recipe_id]
    cmd = _hook_command(recipe_id, host)
    timeout_s = max(recipe.budget_seconds + 30, 60)

    if host == "kiro":
        cfg_path = _kiro_hooks_dir(project_dir, scope, home_dir) / f"secfoo-{recipe_id}.json"
        if cfg_path.is_file():
            return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")
        trigger = "FileSave" if "post_edit" in recipe.events else ("AgentStop" if "stop" in recipe.events else "PreToolUse")
        payload = {
            "version": "v1",
            "hooks": [
                {
                    "name": f"secfoo-{recipe_id}",
                    "trigger": trigger,
                    "matcher": "*" if trigger == "FileSave" else "Bash",
                    "action": {"type": "command", "command": cmd},
                    "timeout": timeout_s,
                    "enabled": True,
                }
            ],
        }
        if not dry_run:
            _write_json_atomic(cfg_path, payload)
        return AutomationChange(recipe_id, host, cfg_path, True, dry_run, "enabled")

    if host == "cline":
        return _enable_cline(
            recipe_id, recipe, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run
        )

    if host == "opencode":
        return _enable_opencode(recipe_id, recipe, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run)
    cfg_path = _resolve_config_path(host, project_dir, scope, home_dir=home_dir)
    if host in ("copilot", "devin") and scope == "project" and _claude_already_covers_recipe(
        project_dir, recipe_id
    ):
        return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "covered_by_claude")
    data = _read_json(cfg_path)
    # .devin/hooks.v1.json keeps the event map at the top level, not under "hooks".
    hooks = data if (host == "devin" and scope == "project") else data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        if host != "devin" or scope != "project":
            data["hooks"] = hooks

    event_key = _event_key_for_host(host, recipe)
    entries = hooks.setdefault(event_key, [])
    if not isinstance(entries, list):
        entries = []
        hooks[event_key] = entries

    cmd = _hook_command(recipe_id, host)
    timeout_s = max(recipe.budget_seconds + 30, 150)

    if host == "copilot":
        copilot_entry = {
            "type": "command",
            "bash": cmd,
            "powershell": cmd,
            "timeoutSec": timeout_s,
            "secfoo_recipe": recipe_id,
        }
        if any(_is_legacy_copilot_entry(e, recipe_id) for e in entries):
            # Upgrade old exec/args entries in place: one new entry at the first legacy position.
            placed = any(isinstance(e, dict) and e.get("bash") == cmd for e in entries)
            upgraded = []
            for e in entries:
                if not _is_legacy_copilot_entry(e, recipe_id):
                    upgraded.append(e)
                elif not placed:
                    upgraded.append(copilot_entry)
                    placed = True
            entries[:] = upgraded
            data.setdefault("version", 1)
            if not dry_run:
                _write_json_atomic(cfg_path, data)
            return AutomationChange(recipe_id, host, cfg_path, True, dry_run, "enabled")

    already_present = any(
        isinstance(e, dict)
        and (
            e.get("command") == cmd
            or e.get("secfoo_recipe") == recipe_id
            or any(isinstance(h, dict) and h.get("command") == cmd for h in e.get("hooks", []))
        )
        for e in entries
    )
    if already_present:
        return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")

    if host == "gemini":
        entries.append(
            {
                "matcher": "run_shell_command" if "pre_shell" in recipe.events else "write_file|replace",
                "sequential": True,
                "hooks": [
                    {
                        "name": f"secfoo-{recipe_id}",
                        "type": "command",
                        "command": cmd,
                        "timeout": max((recipe.budget_seconds + 30) * 1000, 60000),
                    }
                ],
            }
        )
    elif host == "antigravity":
        entry: dict[str, Any] = {
            "enabled": True,
            "command": cmd,
            "timeout": max(recipe.budget_seconds + 30, 30),
            "secfoo_recipe": recipe_id,
        }
        if event_key in ("PreToolUse", "PostToolUse"):
            entry["matcher"] = "run_command" if "pre_shell" in recipe.events else "write_to_file|replace_file_content"
        entries.append(entry)
    elif host == "codex":
        hook_item: dict[str, Any] = {
            "type": "command",
            "command": cmd,
            "timeout": min(timeout_s, 3) if event_key == "SessionEnd" else timeout_s,
        }
        if event_key == "PostToolUse":
            hook_item["async"] = True
        entry: dict[str, Any] = {"hooks": [hook_item]}
        if event_key == "PreToolUse":
            entry["matcher"] = "^Bash$"
        elif event_key == "PostToolUse":
            entry["matcher"] = "apply_patch|Write|Edit"
        entries.append(entry)
    elif host == "copilot":
        data.setdefault("version", 1)
        entries.append(copilot_entry)
    elif host in ("cursor", "grok-build"):
        data.setdefault("version", 1)
        entry: dict[str, Any] = {"command": cmd, "timeout": timeout_s, "secfoo_recipe": recipe_id}
        if event_key == "stop":
            entry["loop_limit"] = 2
        entries.append(entry)
    elif host == "droid":
        matcher = "Bash" if "pre_shell" in recipe.events else "Create|Edit|ApplyPatch"
        entries.append(
            {
                "matcher": matcher,
                "hooks": [{"type": "command", "command": cmd, "timeout": timeout_s}],
            }
        )
    elif host in ("claude", "devin"):
        hook_item: dict[str, Any] = {"type": "command", "command": cmd, "timeout": timeout_s}
        if host == "claude" and event_key == "PostToolUse":
            hook_item["async"] = True
        entries.append(
            {
                "matcher": "Bash" if "pre_shell" in recipe.events else "Write|Edit",
                "hooks": [hook_item],
            }
        )
    else:
        entries.append({"command": cmd, "timeout": timeout_s, "secfoo_recipe": recipe_id})

    if not dry_run:
        _write_json_atomic(cfg_path, data)
    note = (
        "Codex requires reviewing and trusting project hooks before they run; approve them in Codex when prompted."
        if host == "codex"
        else ""
    )
    return AutomationChange(recipe_id, host, cfg_path, True, dry_run, "enabled", note=note)


def disable_recipe(
    recipe_id: str,
    *,
    host: str = "claude",
    project_dir: Path = Path("."),
    scope: str = "project",
    home_dir: Path | None = None,
    dry_run: bool = False,
) -> AutomationChange:
    host = _normalize_host(host)
    if host not in HOST_CONFIG_PATHS:
        raise ValueError(f"Unsupported host {host!r}")
    _validate_scope(host, scope)
    if host in ("kiro", "cline"):
        return _disable_kiro_or_cline(
            recipe_id, host, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run
        )
    elif host == "opencode":
        return _disable_opencode(recipe_id, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run)
    cfg_path = _resolve_config_path(host, project_dir, scope, home_dir=home_dir)
    if not cfg_path.is_file():
        return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")

    data = _read_json(cfg_path)
    # .devin/hooks.v1.json keeps the event map at the top level, not under "hooks".
    hooks = data if (host == "devin" and scope == "project") else data.get("hooks")
    if not isinstance(hooks, dict):
        return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")

    cmd = _hook_command(recipe_id, host)
    removed = False
    for event_key, entries in list(hooks.items()):
        if not isinstance(entries, list):
            continue
        kept = []
        for entry in entries:
            if not isinstance(entry, dict):
                kept.append(entry)
                continue
            if entry.get("command") == cmd or entry.get("secfoo_recipe") == recipe_id:
                removed = True
                continue
            sub = entry.get("hooks")
            if isinstance(sub, list):
                filtered_sub = [h for h in sub if not (isinstance(h, dict) and h.get("command") == cmd)]
                if len(filtered_sub) != len(sub):
                    removed = True
                    if not filtered_sub:
                        continue
                    entry = {**entry, "hooks": filtered_sub}
            kept.append(entry)
        hooks[event_key] = kept

    if removed and not dry_run:
        _write_json_atomic(cfg_path, data)
    return AutomationChange(recipe_id, host, cfg_path, removed, dry_run, "disabled" if removed else "unchanged")


_HOOK_COMMAND = re.compile(r"\bsecfoo hook (\S+)(?: --host (\S+))?")


def _entry_recipes(entry: dict[str, Any], host: str) -> Iterator[tuple[str, str]]:
    """Yield (host, recipe) for flat commands, nested hooks, Copilot's bash and legacy exec/args."""
    match entry:
        case {"exec": "secfoo", "args": ["hook", str(recipe), *_]}:
            yield host, recipe

    hooks = [entry]
    if isinstance(entry.get("hooks"), list):
        hooks.extend(entry["hooks"])
    for hook in hooks:
        if not isinstance(hook, dict):
            continue
        # Copilot entries carry "bash" (and "powershell", the same command) instead of "command".
        command = hook.get("command") or hook.get("bash")
        if not isinstance(command, str):
            continue
        match = _HOOK_COMMAND.search(command)
        if match:
            recipe, declared = match.groups()
            # Only Cursor and Grok Build share a config. Resolve it per command.
            shared = ("cursor", "grok-build")
            actual_host = declared if host in shared and declared in shared else host
            yield actual_host, recipe


def status_automations(project_dir: Path = Path("."), *, home_dir: Path | None = None) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []

    def add(host: str, recipe: str, event: str, path: Path) -> None:
        found.append({"host": host, "recipe": recipe, "event": event, "path": str(path)})

    # Kiro and Cline get one file per recipe / event rather than one JSON config.
    seen_kiro: set[Path] = set()
    seen_cline: set[Path] = set()
    for scope in ("project", "user"):
        for path in sorted(_kiro_hooks_dir(project_dir, scope, home_dir).glob("secfoo-*.json")):
            if path not in seen_kiro:
                seen_kiro.add(path)
                add("kiro", path.stem.removeprefix("secfoo-"), path.stem, path)
        for event in _CLINE_EVENTS:
            path = _cline_hooks_dir(project_dir, scope, home_dir) / event
            if path in seen_cline or not path.is_file():
                continue
            seen_cline.add(path)
            script = path.read_text(encoding="utf-8", errors="replace")
            for match in _HOOK_COMMAND.finditer(script):
                add("cline", match.group(1), event, path)
    seen: set[Path] = set()
    for host in HOST_CONFIG_PATHS:
        if host in ("kiro", "cline"):
            continue
        scopes = ("project", "local", "user") if host == "claude" else ("project", "user")
        for scope in scopes:
            cfg_path = (
                _opencode_plugin_path(project_dir, scope=scope, home_dir=home_dir)
                if host == "opencode"
                else _resolve_config_path(host, project_dir, scope=scope, home_dir=home_dir)
            )
            # cursor and grok-build share .cursor/hooks.json: report it once.
            if cfg_path in seen or not cfg_path.is_file():
                continue
            seen.add(cfg_path)
            if host == "opencode":
                for slot, recipe in _read_opencode_recipe_map(cfg_path).items():
                    add(host, recipe, slot, cfg_path)
                continue
            try:
                data = _read_json(cfg_path)
            except ValueError:
                continue
            hooks = data if host == "devin" else data.get("hooks")
            if not isinstance(hooks, dict):
                continue
            for event_key, entries in hooks.items():
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if isinstance(entry, dict):
                        for actual_host, recipe in _entry_recipes(entry, host):
                            add(actual_host, recipe, event_key, cfg_path)
    return found


def _doctor_codex(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> list[str]:
    issues: list[str] = []
    hooks_json = _codex_config_path(project_dir, scope=scope, home_dir=home_dir)
    config_toml = hooks_json.parent / "config.toml"

    if config_toml.is_file():
        raw_toml = config_toml.read_text(encoding="utf-8")
        if ("[hooks]" in raw_toml or "[[hooks." in raw_toml) and hooks_json.is_file():
            issues.append(
                "codex: both .codex/hooks.json and [hooks] in .codex/config.toml exist; "
                "use one format per layer to avoid duplicate hook warnings"
            )
        if "[features]" in raw_toml and (
            "codex_hooks = false" in raw_toml or "hooks = false" in raw_toml
        ):
            issues.append("codex: hooks are disabled in .codex/config.toml [features]")

    if hooks_json.is_file():
        try:
            data = _read_json(hooks_json)
        except ValueError as exc:
            issues.append(f"codex: invalid JSON in {hooks_json}: {exc}")
            return issues
        hooks = data.get("hooks")
        if isinstance(hooks, dict):
            session_end = hooks.get("SessionEnd")
            if isinstance(session_end, list):
                for entry in session_end:
                    if not isinstance(entry, dict):
                        continue
                    for h in entry.get("hooks", []):
                        if isinstance(h, dict) and isinstance(h.get("timeout"), (int, float)) and h["timeout"] > 3:
                            issues.append("codex: SessionEnd hooks have a 3 s maximum timeout")
    return issues


def doctor_automations(
    project_dir: Path = Path("."),
    *,
    tool: str | None = None,
    home_dir: Path | None = None,
) -> list[str]:
    issues: list[str] = []
    seen_kiro: set[Path] = set()
    for scope in ("project", "user"):
        kiro_hooks = _kiro_hooks_dir(project_dir, scope, home_dir).glob("secfoo-*.json") if tool in (None, "kiro") else ()
        for kiro_hook in sorted(kiro_hooks):
            if kiro_hook in seen_kiro:
                continue
            seen_kiro.add(kiro_hook)
            try:
                _read_json(kiro_hook)
            except ValueError as exc:
                issues.append(f"kiro: invalid JSON in {kiro_hook}: {exc}")
    seen: set[Path] = set()
    for host in HOST_CONFIG_PATHS:
        if host in ("kiro", "cline") or (tool and host != tool):
            continue
        if host == "codex":
            for scope in ("project", "user"):
                issues.extend(_doctor_codex(project_dir, scope=scope, home_dir=home_dir))
            continue
        if host == "opencode":
            continue
        for scope in ("project", "user"):
            cfg_path = _resolve_config_path(host, project_dir, scope=scope, home_dir=home_dir)
            if cfg_path in seen or not cfg_path.is_file():
                continue
            seen.add(cfg_path)
            try:
                data = _read_json(cfg_path)
            except ValueError as exc:
                issues.append(f"{host}: invalid JSON in {cfg_path}: {exc}")
                continue
            if host == "devin":
                for event_key, entries in data.items():
                    if not isinstance(entries, list):
                        continue
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        for h in entry.get("hooks", []):
                            if isinstance(h, dict) and "timeout" not in h:
                                issues.append(f"devin: hook in {event_key} should set an explicit timeout (hooks do not run in Restricted Mode)")

    # Check Claude Code settings files for admin/global hook-disabling flags (#243)
    claude_paths = (
        project_dir / ".claude" / "settings.json",
        project_dir / ".claude" / "settings.local.json",
        (home_dir or Path.home()) / ".claude" / "settings.json",
    )
    for claude_path in claude_paths if tool in (None, "claude") else ():
        if not claude_path.is_file():
            continue
        try:
            data = _read_json(claude_path)
        except ValueError:
            continue
        if data.get("disableAllHooks") is True:
            issues.append(
                f"claude: disableAllHooks=true in {claude_path} disables all secfoo hooks; remove or set to false."
            )
        if data.get("allowManagedHooksOnly") is True:
            issues.append(
                f"claude: allowManagedHooksOnly=true in {claude_path} blocks project/user hooks; managed policy is required."
            )
    return issues
