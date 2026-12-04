"""Enable, disable, inspect, and diagnose per-tool automation hooks (`secfoo automations`, #242)."""

from __future__ import annotations

import difflib
import json
import logging
import os
import shlex
import shutil
import sqlite3
import subprocess  # nosec B404 -- fixed version probe argv, no shell=True
import sys
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path
from typing import Any

from secfoo import cloud
from secfoo.automations.hosts import HOSTS, get_host_adapter
from secfoo.automations.recipes import AutomationRecipe, load_all_recipes, load_recipe
from secfoo.config import write_private_text
from secfoo.storage.repository import RunRepository

logger = logging.getLogger(__name__)

_MANAGED_TAG = "_secfoo_managed"
_EVENT_TO_CLAUDE = {
    "pre_shell": "PreToolUse",
    "post_edit": "PostToolUse",
    "turn_end": "Stop",
    "session_start": "SessionStart",
    "session_end": "SessionEnd",
}


@dataclass(frozen=True)
class EnableResult:
    target_path: Path
    changed: bool
    diff: str
    warnings: tuple[str, ...] = ()
    dry_run: bool = False


def resolve_secfoo_executable() -> str:
    """Return an explicit path/command for hooks running under a minimal PATH."""
    found = shutil.which("secfoo")
    if found:
        return str(Path(found).resolve())
    return f"{Path(sys.executable).resolve()} -m secfoo.cli"


def build_hook_command(recipe: AutomationRecipe, host_id: str, *, mode: str | None = None, secfoo_cmd: str | None = None) -> str:
    exe = secfoo_cmd or resolve_secfoo_executable()
    if " -m " in exe:
        parts = exe.split()
        quoted = " ".join(shlex.quote(p) for p in parts[:1]) + " -m " + parts[-1]
    else:
        quoted = shlex.quote(exe)
    cmd = f"{quoted} hook {recipe.id} --host {host_id}"
    if mode and mode != recipe.default_mode:
        cmd += f" --mode {mode}"
    return cmd


def target_config_path(host_id: str, *, scope: str, project_root: Path | None = None) -> Path:
    root = (project_root or Path.cwd()).resolve()
    clean_scope = (scope or "project").strip().lower()
    if clean_scope not in {"project", "user", "local"}:
        raise ValueError(f"Unsupported scope {scope!r}; use project, user, or local.")

    if host_id == "claude-code":
        if clean_scope == "user":
            return Path.home() / ".claude" / "settings.json"
        if clean_scope == "local":
            return root / ".claude" / "settings.local.json"
        return root / ".claude" / "settings.json"
    if host_id == "grok-build":
        return (Path.home() / ".cursor" / "hooks.json") if clean_scope == "user" else (root / ".cursor" / "hooks.json")
    if host_id == "copilot":
        copilot_home = os.environ.get("COPILOT_HOME")
        user_dir = (Path(copilot_home).expanduser() if copilot_home else Path.home() / ".copilot") / "hooks"
        return (user_dir / "secfoo.json") if clean_scope == "user" else (root / ".github" / "hooks" / "secfoo.json")
    if host_id == "codex":
        codex_home = os.environ.get("CODEX_HOME")
        user_dir = Path(codex_home).expanduser() if codex_home else (Path.home() / ".codex")
        return (user_dir / "hooks.json") if clean_scope == "user" else (root / ".codex" / "hooks.json")
    if host_id == "gemini-cli":
        return (Path.home() / ".gemini" / "settings.json") if clean_scope == "user" else (root / ".gemini" / "settings.json")
    if host_id == "antigravity":
        return (Path.home() / ".gemini" / "config" / "hooks.json") if clean_scope == "user" else (root / ".agents" / "hooks.json")
    if host_id == "devin":
        if clean_scope == "user":
            if sys.platform == "win32" and os.environ.get("APPDATA"):
                return Path(os.environ["APPDATA"]) / "devin" / "config.json"
            return Path.home() / ".config" / "devin" / "config.json"
        return root / ".devin" / "hooks.v1.json"
    if host_id == "droid":
        return (Path.home() / ".factory" / "hooks.json") if clean_scope == "user" else (root / ".factory" / "hooks.json")
    if host_id == "opencode":
        return (
            (Path.home() / ".config" / "opencode" / "plugins" / "secfoo.ts")
            if clean_scope == "user"
            else (root / ".opencode" / "plugins" / "secfoo.ts")
        )
    if host_id == "kiro":
        return (Path.home() / ".kiro" / "hooks") if clean_scope == "user" else (root / ".kiro" / "hooks")
    if host_id == "cline":
        return (Path.home() / "Documents" / "Cline" / "Hooks") if clean_scope == "user" else (root / ".clinerules" / "hooks")
    raise ValueError(f"No hook config path defined for host {host_id!r}")


def _matcher_for_recipe(recipe: AutomationRecipe, host_id: str) -> str:
    if recipe.id == "commit-guard":
        return "Bash" if host_id in {"claude-code", "codex", "devin", "droid"} else "run_command"
    if recipe.id in {"dependency-watch", "design-review", "ai-feature-review"}:
        if host_id == "droid":
            return "Create|Edit|ApplyPatch"
        return "Write|Edit|MultiEdit"
    return ""


def _read_json_doc(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{path}: expected top-level JSON object")  # noqa: TRY004 -- ValueError matches callers' config error handling
    return parsed


def _build_claude_entry(recipe: AutomationRecipe, host_id: str, cmd: str, *, adapter_default_timeout: int) -> tuple[str, dict[str, Any]]:
    event_key = _EVENT_TO_CLAUDE.get(recipe.events[0], "PreToolUse")
    explicit_timeout = max(adapter_default_timeout, recipe.budget_seconds + 15)
    if recipe.id == "session-flush":
        explicit_timeout = 2  # keep within Claude's 1.5-2s SessionEnd expectation
    hook_def: dict[str, Any] = {
        "type": "command",
        "command": cmd,
        "timeout": explicit_timeout,
        _MANAGED_TAG: recipe.id,
    }
    if not recipe.blocking and event_key == "PostToolUse":
        if recipe.id == "dependency-watch":
            hook_def["asyncRewake"] = True
        else:
            hook_def["async"] = True
    group: dict[str, Any] = {"hooks": [hook_def]}
    matcher = _matcher_for_recipe(recipe, host_id)
    if matcher:
        group["matcher"] = matcher
    return event_key, group


def _merge_claude_like_hooks(doc: dict[str, Any], recipe: AutomationRecipe, host_id: str, cmd: str, *, enable: bool, adapter_default_timeout: int) -> dict[str, Any]:
    new_doc = json.loads(json.dumps(doc))
    hooks_section = new_doc.setdefault("hooks", {})
    if not isinstance(hooks_section, dict):
        hooks_section = {}
        new_doc["hooks"] = hooks_section

    event_key, new_group = _build_claude_entry(recipe, host_id, cmd, adapter_default_timeout=adapter_default_timeout)
    existing_groups = hooks_section.get(event_key)
    if not isinstance(existing_groups, list):
        existing_groups = []

    filtered_groups: list[dict[str, Any]] = []
    for grp in existing_groups:
        if not isinstance(grp, dict):
            filtered_groups.append(grp)
            continue
        inner = grp.get("hooks")
        if isinstance(inner, list):
            kept_hooks = [
                h for h in inner
                if not (isinstance(h, dict) and h.get(_MANAGED_TAG) == recipe.id)
                and not (isinstance(h, dict) and f"hook {recipe.id} " in str(h.get("command") or ""))
            ]
            if kept_hooks:
                grp_copy = dict(grp)
                grp_copy["hooks"] = kept_hooks
                filtered_groups.append(grp_copy)
        else:
            filtered_groups.append(grp)

    if enable:
        filtered_groups.append(new_group)
    if filtered_groups:
        hooks_section[event_key] = filtered_groups
    else:
        hooks_section.pop(event_key, None)
    if not hooks_section:
        new_doc.pop("hooks", None)
    return new_doc


def generate_plugin_hooks_json(host_id: str = "claude-code", *, enabled: bool = False) -> dict[str, Any]:
    """Generate clean `hooks/hooks.json` payload directly from built-in recipes (#242 item 10)."""
    recipes = load_all_recipes()
    adapter = get_host_adapter(host_id)
    hooks: dict[str, list[dict[str, Any]]] = {}
    for recipe in sorted(recipes.values(), key=attrgetter("id")):
        if recipe.events[0] in {"manual", "schedule"}:
            continue
        cmd = f"secfoo hook {recipe.id} --host {host_id}"
        event_key, group = _build_claude_entry(recipe, host_id, cmd, adapter_default_timeout=adapter.default_timeout_seconds)
        if not enabled:
            for item in group["hooks"]:
                item["enabled"] = False
        hooks.setdefault(event_key, []).append(group)
    return {"description": f"Pre-built secfoo automation recipes for {adapter.display_name} (disabled by default)", "hooks": hooks}


def _build_hook_argv(recipe: AutomationRecipe, host_id: str, *, mode: str | None = None, secfoo_cmd: str | None = None) -> list[str]:
    exe = secfoo_cmd or resolve_secfoo_executable()
    if " -m " in exe:
        parts = exe.split()
        argv = [*parts[:1], "-m", parts[-1]]
    else:
        argv = [exe]
    argv.extend(["hook", recipe.id, "--host", host_id])
    if mode and mode != recipe.default_mode:
        argv.extend(["--mode", mode])
    return argv


_OPENCODE_MANAGED_START = "// SECFOO_MANAGED_RECIPES_START "
_OPENCODE_MANAGED_END = " // SECFOO_MANAGED_RECIPES_END"


def _read_opencode_recipes(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith(_OPENCODE_MANAGED_START) and line.endswith(_OPENCODE_MANAGED_END):
            raw = line[len(_OPENCODE_MANAGED_START) : -len(_OPENCODE_MANAGED_END)].strip()
            try:
                parsed = json.loads(raw)
            except ValueError as exc:
                raise ValueError(f"{path}: corrupt secfoo managed recipes block: {exc}") from exc
            if isinstance(parsed, dict):
                return parsed
            raise ValueError(f"{path}: expected JSON object in managed recipes block")
    raise ValueError(f"{path}: existing plugin is not managed by secfoo; refusing to overwrite")


def _render_opencode_plugin(recipes_cfg: dict[str, dict[str, Any]]) -> str:
    header_json = json.dumps(recipes_cfg, sort_keys=True)
    pretty_json = json.dumps(recipes_cfg, indent=2, sort_keys=True)
    return (
        f"{_OPENCODE_MANAGED_START}{header_json}{_OPENCODE_MANAGED_END}\n"
        "// Generated by `secfoo automations enable --tool opencode`. Targets OpenCode 1.18+ server plugin hooks.\n"
        'import { spawnSync } from "node:child_process";\n\n'
        f"export const SECFOO_RECIPES: Record<string, any> = {pretty_json};\n\n"
        "function automationDepth(): number {\n"
        '  const parsed = Number.parseInt(process.env.SECFOO_AUTOMATION_DEPTH ?? "0", 10);\n'
        "  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;\n"
        "}\n\n"
        "function runHook(command: string[], timeoutMs: number, payload: Record<string, unknown>) {\n"
        "  if (automationDepth() >= 1 || !Array.isArray(command) || command.length === 0) return null;\n"
        "  const [bin, ...args] = command;\n"
        "  const res = spawnSync(bin, args, {\n"
        "    input: JSON.stringify(payload),\n"
        '    encoding: "utf8",\n'
        "    shell: false,\n"
        "    timeout: timeoutMs,\n"
        "    env: { ...process.env, SECFOO_AUTOMATION_DEPTH: String(automationDepth() + 1) },\n"
        "  });\n"
        '  const out = typeof res.stdout === "string" ? res.stdout.trim() : "";\n'
        "  if (!out) return null;\n"
        "  try { return JSON.parse(out); } catch { return null; }\n"
        "}\n\n"
        "function matchesTool(entry: { tools?: string[] }, toolName: unknown): boolean {\n"
        "  if (!entry.tools || entry.tools.length === 0) return true;\n"
        '  const clean = typeof toolName === "string" ? toolName.trim().toLowerCase() : "";\n'
        "  return entry.tools.some((t) => t.toLowerCase() === clean);\n"
        "}\n\n"
        "export const SecfooPlugin = async (ctx: any) => ({\n"
        '  "tool.execute.before": async (input: any, output: any) => {\n'
        '    for (const entry of Object.values(SECFOO_RECIPES)) {\n'
        '      if (entry.event !== "pre_shell" || !matchesTool(entry, input?.tool)) continue;\n'
        '      const res = runHook(entry.command, entry.timeoutMs ?? 60000, {\n'
        '        plugin_source: "opencode", hook: "tool.execute.before", tool: input?.tool,\n'
        "        sessionID: input?.sessionID, directory: ctx?.directory, worktree: ctx?.worktree,\n"
        "        args: output?.args ?? input?.args ?? {},\n"
        "      });\n"
        '      if (res?.decision === "deny") throw new Error(res.reason || res.message || "Blocked by secfoo.");\n'
        "    }\n"
        "  },\n"
        '  "tool.execute.after": async (input: any) => {\n'
        '    for (const entry of Object.values(SECFOO_RECIPES)) {\n'
        '      if (entry.event !== "post_edit" || !matchesTool(entry, input?.tool)) continue;\n'
        '      const res = runHook(entry.command, entry.timeoutMs ?? 120000, {\n'
        '        plugin_source: "opencode", hook: "tool.execute.after", tool: input?.tool,\n'
        "        sessionID: input?.sessionID, directory: ctx?.directory, worktree: ctx?.worktree,\n"
        "        args: input?.args ?? {},\n"
        "      });\n"
        "      const msg = res?.additionalContext || res?.message;\n"
        "      if (msg && ctx?.session?.synthetic) await ctx.session.synthetic({ sessionID: input?.sessionID, text: msg });\n"
        "    }\n"
        "  },\n"
        '  "session.created": async (input: any) => {\n'
        '    const sid = input?.sessionID ?? input?.properties?.info?.id;\n'
        '    for (const entry of Object.values(SECFOO_RECIPES)) {\n'
        '      if (entry.event !== "session_start") continue;\n'
        '      const res = runHook(entry.command, entry.timeoutMs ?? 15000, {\n'
        '        plugin_source: "opencode", hook: "session.created", sessionID: sid,\n'
        "        directory: ctx?.directory, worktree: ctx?.worktree,\n"
        "      });\n"
        "      const msg = res?.additionalContext || res?.message;\n"
        "      if (msg && ctx?.session?.synthetic) await ctx.session.synthetic({ sessionID: sid, text: msg });\n"
        "    }\n"
        "  },\n"
        '  "session.idle": async (input: any) => {\n'
        '    const sid = input?.sessionID ?? input?.properties?.sessionID;\n'
        '    for (const entry of Object.values(SECFOO_RECIPES)) {\n'
        '      if (entry.event !== "turn_end") continue;\n'
        '      const res = runHook(entry.command, entry.timeoutMs ?? 120000, {\n'
        '        plugin_source: "opencode", hook: "session.idle", sessionID: sid,\n'
        "        directory: ctx?.directory, worktree: ctx?.worktree,\n"
        "      });\n"
        "      const msg = res?.message || res?.additionalContext;\n"
        '      if (res?.decision === "followup" && msg && ctx?.session?.prompt) await ctx.session.prompt({ sessionID: sid, text: msg });\n'
        "    }\n"
        "  },\n"
        '  "session.deleted": async (input: any) => {\n'
        '    const sid = input?.sessionID ?? input?.properties?.info?.id;\n'
        '    for (const entry of Object.values(SECFOO_RECIPES)) {\n'
        '      if (entry.event !== "session_end") continue;\n'
        '      runHook(entry.command, entry.timeoutMs ?? 2000, {\n'
        '        plugin_source: "opencode", hook: "session.deleted", sessionID: sid,\n'
        "        directory: ctx?.directory, worktree: ctx?.worktree,\n"
        "      });\n"
        "    }\n"
        "  },\n"
        "});\n\n"
        "export default SecfooPlugin;\n"
    )


def _opencode_tools_for_recipe(recipe: AutomationRecipe) -> list[str]:
    if recipe.id == "commit-guard":
        return ["bash", "shell", "run_command"]
    if recipe.events[0] == "post_edit":
        return ["edit", "write", "multiedit", "apply_patch"]
    return []


def enable_automation(
    recipe_id: str,
    *,
    tool: str,
    scope: str = "project",
    mode: str | None = None,
    dry_run: bool = False,
    project_root: Path | None = None,
) -> EnableResult:
    recipe = load_recipe(recipe_id)
    adapter = get_host_adapter(tool)
    path = target_config_path(adapter.host_id, scope=scope, project_root=project_root)
    warnings: list[str] = []
    if scope == "project":
        warnings.append(f"Modifying project-scoped {path.name}; committing this file affects everyone who opens this repository.")

    if adapter.host_id == "opencode":
        old_text = path.read_text(encoding="utf-8") if path.is_file() else ""
        recipes_cfg = _read_opencode_recipes(path) if path.is_file() else {}
        entry: dict[str, Any] = {
            "event": recipe.events[0],
            "command": _build_hook_argv(recipe, "opencode", mode=mode),
            "timeoutMs": max(adapter.default_timeout_seconds, recipe.budget_seconds + 15) * 1000,
        }
        tools = _opencode_tools_for_recipe(recipe)
        if tools:
            entry["tools"] = tools
        recipes_cfg[recipe.id] = entry
        new_text = _render_opencode_plugin(recipes_cfg)
        diff = "".join(
            difflib.unified_diff(old_text.splitlines(keepends=True), new_text.splitlines(keepends=True), fromfile=str(path), tofile=str(path))
        )
        changed = old_text != new_text
        if changed and not dry_run:
            if scope == "user":
                write_private_text(path, new_text)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(new_text, encoding="utf-8")
        return EnableResult(target_path=path, changed=changed, diff=diff, warnings=tuple(warnings), dry_run=dry_run)

    cmd = build_hook_command(recipe, adapter.host_id, mode=mode)

    old_text = path.read_text(encoding="utf-8") if path.is_file() else ""
    old_doc = _read_json_doc(path)
    new_doc = _merge_claude_like_hooks(
        old_doc, recipe, adapter.host_id, cmd, enable=True, adapter_default_timeout=adapter.default_timeout_seconds,
    )
    new_text = json.dumps(new_doc, indent=2) + "\n"
    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=str(path),
            tofile=str(path),
        )
    )
    changed = old_text != new_text
    if changed and not dry_run:
        if scope == "user":
            write_private_text(path, new_text)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(new_text, encoding="utf-8")
    return EnableResult(target_path=path, changed=changed, diff=diff, warnings=tuple(warnings), dry_run=dry_run)


def disable_automation(
    recipe_id: str,
    *,
    tool: str,
    scope: str = "project",
    dry_run: bool = False,
    project_root: Path | None = None,
) -> EnableResult:
    recipe = load_recipe(recipe_id)
    adapter = get_host_adapter(tool)
    path = target_config_path(adapter.host_id, scope=scope, project_root=project_root)
    if not path.is_file():
        return EnableResult(target_path=path, changed=False, diff="", dry_run=dry_run)

    if adapter.host_id == "opencode":
        old_text = path.read_text(encoding="utf-8")
        try:
            recipes_cfg = _read_opencode_recipes(path)
        except ValueError:
            return EnableResult(target_path=path, changed=False, diff="", dry_run=dry_run)
        if recipe.id not in recipes_cfg:
            return EnableResult(target_path=path, changed=False, diff="", dry_run=dry_run)
        recipes_cfg.pop(recipe.id, None)
        new_text = _render_opencode_plugin(recipes_cfg) if recipes_cfg else ""
        diff = "".join(
            difflib.unified_diff(old_text.splitlines(keepends=True), new_text.splitlines(keepends=True), fromfile=str(path), tofile=str(path))
        )
        if not dry_run:
            if recipes_cfg:
                if scope == "user":
                    write_private_text(path, new_text)
                else:
                    path.write_text(new_text, encoding="utf-8")
            else:
                path.unlink()
        return EnableResult(target_path=path, changed=True, diff=diff, dry_run=dry_run)

    old_text = path.read_text(encoding="utf-8")
    old_doc = _read_json_doc(path)
    new_doc = _merge_claude_like_hooks(
        old_doc, recipe, adapter.host_id, "", enable=False, adapter_default_timeout=adapter.default_timeout_seconds,
    )
    new_text = json.dumps(new_doc, indent=2) + "\n" if new_doc else "{}\n"
    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=str(path),
            tofile=str(path),
        )
    )
    changed = old_text != new_text
    if changed and not dry_run:
        if scope == "user":
            write_private_text(path, new_text)
        else:
            path.write_text(new_text, encoding="utf-8")
    return EnableResult(target_path=path, changed=changed, diff=diff, dry_run=dry_run)


def list_enabled_recipes(tool: str, *, project_root: Path | None = None) -> set[str]:
    enabled: set[str] = set()
    for scope in ("user", "project", "local"):
        try:
            path = target_config_path(tool, scope=scope, project_root=project_root)
        except ValueError:
            continue
        if not path.is_file():
            continue
        if tool == "opencode":
            try:
                enabled.update(_read_opencode_recipes(path).keys())
            except (OSError, ValueError):
                continue
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        hooks = doc.get("hooks") if isinstance(doc, dict) else None
        if not isinstance(hooks, dict):
            continue
        for groups in hooks.values():
            if not isinstance(groups, list):
                continue
            for grp in groups:
                if not isinstance(grp, dict):
                    continue
                for h in grp.get("hooks") or []:
                    if isinstance(h, dict):
                        tag = h.get(_MANAGED_TAG)
                        if isinstance(tag, str) and not h.get("enabled") is False:
                            enabled.add(tag)
    return enabled


def collect_automation_status(*, project_root: Path | None = None) -> dict[str, Any]:
    recipes = load_all_recipes()
    enabled_by_tool = {hid: sorted(list_enabled_recipes(hid, project_root=project_root)) for hid in sorted(HOSTS)}
    last_runs: dict[str, dict[str, Any]] = {}
    queued_count = 0
    try:
        with RunRepository() as repo:
            for r in repo.list_runs(limit=200):
                if r.trigger and r.trigger.get("recipe") and r.trigger["recipe"] not in last_runs:
                    last_runs[r.trigger["recipe"]] = {
                        "status": r.status,
                        "host": r.trigger.get("host"),
                        "started_at": r.started_at,
                        "run_uuid": r.run_uuid,
                    }
            queued_count = len(repo.list_unsynced_runs(include_all_outcomes=True))
    except (OSError, sqlite3.Error) as exc:
        logger.debug("status repository read skipped: %s", exc)
    return {
        "recipes": sorted(recipes),
        "enabled_by_tool": enabled_by_tool,
        "last_runs": last_runs,
        "queued_reports": queued_count,
    }


def _probe_binary_version(binary_name: str) -> tuple[bool, str | None]:
    path = shutil.which(binary_name)
    if not path:
        return False, None
    try:
        res = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5, check=False)  # nosec B603
        ver = (res.stdout or res.stderr or "").strip().splitlines()[0] if (res.stdout or res.stderr) else None
        return True, ver
    except (OSError, subprocess.SubprocessError):
        return True, None


def run_doctor(*, tool: str | None = None, project_root: Path | None = None) -> list[dict[str, Any]]:
    targets = [tool] if tool else sorted(HOSTS)
    root = (project_root or Path.cwd()).resolve()
    portal_ok = False
    portal_detail = "local only (no cloud key configured)"
    try:
        cfg = cloud.load_cloud_config()
        if cfg is not None:
            try:
                cloud.whoami(cfg, timeout=3.0)
                portal_ok = True
                portal_detail = f"reachable ({cfg.portal_url})"
            except cloud.CloudError as exc:
                portal_detail = f"unreachable: {cloud.redact_secret(str(exc), cfg.api_key)}"
    except cloud.CloudError as exc:
        portal_detail = cloud.redact_secret(str(exc))

    checks: list[dict[str, Any]] = []
    secfoo_path = resolve_secfoo_executable()
    for hid in targets:
        get_host_adapter(hid)
        bin_name = "claude" if hid == "claude-code" else hid.split("-")[0]
        installed, version = _probe_binary_version(bin_name)
        warnings: list[str] = []
        if hid == "claude-code":
            for scope in ("user", "project", "local"):
                p = target_config_path("claude-code", scope=scope, project_root=root)
                if p.is_file():
                    try:
                        doc = json.loads(p.read_text(encoding="utf-8"))
                        if doc.get("disableAllHooks"):
                            warnings.append(f"{p}: disableAllHooks=true turns secfoo hooks off.")
                        if doc.get("allowManagedHooksOnly"):
                            warnings.append(f"{p}: allowManagedHooksOnly=true ignores user/project hooks.")
                    except (OSError, ValueError) as exc:
                        logger.debug("ignoring unreadable claude settings %s: %s", p, exc)
        checks.append({
            "host": hid,
            "installed": installed,
            "version": version,
            "enabled_recipes": sorted(list_enabled_recipes(hid, project_root=root)),
            "secfoo_executable": secfoo_path,
            "portal_reachable": portal_ok,
            "portal_detail": portal_detail,
            "warnings": warnings,
        })
    return checks
