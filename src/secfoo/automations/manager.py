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
    "gemini": (".gemini/hooks.json", "BeforeTool"),
    "antigravity": (".agents/hooks.json", "PreToolUse"),
    "copilot": (".github/hooks/secfoo.json", "preToolUse"),
    "kiro": (".kiro/hooks/secfoo.json", "preToolUse"),
    "droid": (".factory/settings.json", "PreToolUse"),
    "codex": (".codex/hooks.json", "PreToolUse"),
    "opencode": (".opencode/hooks.json", "preToolUse"),
    "cline": (".clinerules/hooks/PreToolUse", "PreToolUse"),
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


def _kiro_hooks_dir(project_dir: Path, scope: str, home_dir: Path | None) -> Path:
    base = (home_dir if home_dir is not None else Path.home()) if scope == "user" else project_dir
    return base / ".kiro" / "hooks"


def _cline_hooks_dir(project_dir: Path, scope: str, home_dir: Path | None) -> Path:
    if scope == "user":
        return (home_dir if home_dir is not None else Path.home()) / "Documents" / "Cline" / "Hooks"
    return project_dir / ".clinerules" / "hooks"


def _disable_kiro_or_cline(
    recipe_id: str, host: str, *, project_dir: Path, scope: str, home_dir: Path | None, dry_run: bool
) -> AutomationChange:
    if host == "kiro":
        candidates = [_kiro_hooks_dir(project_dir, scope, home_dir) / f"secfoo-{recipe_id}.json"]
    else:
        cline_dir = _cline_hooks_dir(project_dir, scope, home_dir)
        candidates = [cline_dir / event for event in _CLINE_EVENTS]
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
    recipes = load_recipes(user_dir=user_recipes_dir)
    if recipe_id not in recipes:
        raise ValueError(f"Unknown recipe {recipe_id!r}")
    if host not in HOST_CONFIG_PATHS:
        raise ValueError(f"Unsupported host {host!r}")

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
        event_name = "PostToolUse" if "post_edit" in recipe.events else ("TaskComplete" if "stop" in recipe.events else "PreToolUse")
        cfg_path = _cline_hooks_dir(project_dir, scope, home_dir) / event_name
        if cfg_path.is_file():
            existing = cfg_path.read_text(encoding="utf-8", errors="replace")
            if cmd in existing:
                return AutomationChange(recipe_id, host, cfg_path, False, dry_run, "unchanged")
            # Cline runs one script per event: never overwrite a hook the user wrote.
            return AutomationChange(
                recipe_id,
                host,
                cfg_path,
                False,
                dry_run,
                "skipped",
                note=f"{cfg_path} already exists and is not a secfoo hook; add `{cmd}` to it yourself.",
            )
        script = f"#!/usr/bin/env sh\nexec {cmd}\n"
        if not dry_run:
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(script, encoding="utf-8")
            cfg_path.chmod(0o755)
        return AutomationChange(
            recipe_id,
            host,
            cfg_path,
            True,
            dry_run,
            "enabled",
            note="Enable hooks in the Cline Hooks tab so this script runs.",
        )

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

    if host in ("claude", "droid"):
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
    if host not in HOST_CONFIG_PATHS:
        raise ValueError(f"Unsupported host {host!r}")
    if host in ("kiro", "cline"):
        return _disable_kiro_or_cline(
            recipe_id, host, project_dir=project_dir, scope=scope, home_dir=home_dir, dry_run=dry_run
        )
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
    # Kiro and Cline get one file per recipe / event rather than one JSON config.
    for path in sorted(_kiro_hooks_dir(project_dir, "project", None).glob("secfoo-*.json")):
        found.append({"host": "kiro", "event": path.stem, "path": str(path)})
    for event in _CLINE_EVENTS:
        path = _cline_hooks_dir(project_dir, "project", None) / event
        if path.is_file() and "secfoo hook " in path.read_text(encoding="utf-8", errors="replace"):
            found.append({"host": "cline", "event": event, "path": str(path)})
    for host, (rel_path, _) in HOST_CONFIG_PATHS.items():
        if host in ("kiro", "cline"):
            continue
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
    for kiro_hook in sorted(_kiro_hooks_dir(project_dir, "project", None).glob("secfoo-*.json")):
        try:
            _read_json(kiro_hook)
        except ValueError as exc:
            issues.append(f"kiro: invalid JSON in {kiro_hook}: {exc}")
    for host, (rel_path, _) in HOST_CONFIG_PATHS.items():
        if host in ("kiro", "cline"):
            continue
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
