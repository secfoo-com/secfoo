"""Configuration manager for `secfoo automations` (#242)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secfoo.automations.recipes import Recipe, load_recipes

HOST_CONFIG_PATHS: dict[str, tuple[str, str]] = {
    "claude": (".claude/settings.json", "PreToolUse"),
    "cursor": (".cursor/hooks.json", "preToolUse"),
    "gemini": (".gemini/settings.json", "BeforeTool"),
    "antigravity": (".agents/hooks.json", "PreToolUse"),
    "copilot": (".github/hooks/secfoo.json", "preToolUse"),
    "kiro": (".kiro/hooks/secfoo.json", "preToolUse"),
    "droid": (".factory/settings.json", "PreToolUse"),
    "codex": (".codex/hooks.json", "PreToolUse"),
    "opencode": (".opencode/hooks.json", "preToolUse"),
}


@dataclass(frozen=True)
class AutomationChange:
    recipe_id: str
    host: str
    config_path: Path
    changed: bool
    dry_run: bool
    action: str  # "enabled" | "disabled" | "unchanged"


def _normalize_host(host: str) -> str:
    return "antigravity" if host == "agy" else host


def _antigravity_config_path(project_dir: Path, *, scope: str = "project", home_dir: Path | None = None) -> Path:
    if scope == "user":
        base = home_dir if home_dir is not None else Path.home()
        return base / ".gemini" / "config" / "hooks.json"
    return project_dir / ".agents" / "hooks.json"


def _event_key_for_host(host: str, recipe: Recipe) -> str:
    if host == "claude":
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
    if host == "gemini":
        base = (home_dir if home_dir is not None else Path.home()) if scope == "user" else project_dir
        return base / ".gemini" / "settings.json"
    if host == "antigravity":
        return _antigravity_config_path(project_dir, scope=scope, home_dir=home_dir)
    rel_path, _ = HOST_CONFIG_PATHS[host]
    return project_dir / rel_path


def _hook_command(recipe_id: str, host: str) -> str:
    return f"secfoo hook {recipe_id} --host {host}"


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

    recipe = recipes[recipe_id]
    cfg_path = _resolve_config_path(host, project_dir, scope, home_dir=home_dir)
    data = _read_json(cfg_path)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        data["hooks"] = hooks

    event_key = _event_key_for_host(host, recipe)
    entries = hooks.setdefault(event_key, [])
    if not isinstance(entries, list):
        entries = []
        hooks[event_key] = entries

    cmd = _hook_command(recipe_id, host)
    timeout_s = max(recipe.budget_seconds + 30, 150)

    already_present = any(
        isinstance(e, dict)
        and (
            e.get("command") == cmd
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
    elif host in ("claude", "droid"):
        entries.append(
            {
                "matcher": "Bash" if "pre_shell" in recipe.events else "Write|Edit",
                "hooks": [{"type": "command", "command": cmd, "timeout": timeout_s}],
            }
        )
    else:
        entries.append({"command": cmd, "timeout": timeout_s, "secfoo_recipe": recipe_id})

    if not dry_run:
        _write_json_atomic(cfg_path, data)
    return AutomationChange(recipe_id, host, cfg_path, True, dry_run, "enabled")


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
    cfg_path = _resolve_config_path(host, project_dir, scope, home_dir=home_dir)
    if not cfg_path.is_file():
        return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")

    data = _read_json(cfg_path)
    hooks = data.get("hooks")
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


def status_automations(project_dir: Path = Path(".")) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for host, (rel_path, _) in HOST_CONFIG_PATHS.items():
        cfg_path = project_dir / rel_path
        if not cfg_path.is_file():
            continue
        data = _read_json(cfg_path)
        hooks = data.get("hooks")
        if not isinstance(hooks, dict):
            continue
        for event_key, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                raw_dump = json.dumps(entry)
                if "secfoo hook " in raw_dump:
                    found.append({"host": host, "event": str(event_key), "path": str(cfg_path)})
    return found


def doctor_automations(
    project_dir: Path = Path("."),
    *,
    home_dir: Path | None = None,
) -> list[str]:
    issues: list[str] = []
    for host, (rel_path, _) in HOST_CONFIG_PATHS.items():
        cfg_path = project_dir / rel_path
        if not cfg_path.is_file():
            continue
        try:
            _read_json(cfg_path)
        except ValueError as exc:
            issues.append(f"{host}: invalid JSON in {cfg_path}: {exc}")

    # Check Claude Code settings files for admin/global hook-disabling flags (#243)
    claude_paths = (
        project_dir / ".claude" / "settings.json",
        project_dir / ".claude" / "settings.local.json",
        (home_dir or Path.home()) / ".claude" / "settings.json",
    )
    for claude_path in claude_paths:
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
