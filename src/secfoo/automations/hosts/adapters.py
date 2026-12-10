"""Host adapter registry for supported AI coding tools (#242)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts import (
    antigravity,
    claude,
    cline,
    codex,
    copilot,
    devin,
    droid,
    gemini_cli,
    grok_build,
    kiro,
    opencode,
)
from secfoo.automations.hosts.base import HookEvent, HookResult


def _parse_generic(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    ev = claude.parse(stdin_json, env)
    loop_active = (
        ev.loop_active
        or bool(stdin_json.get("continuationActive", False))
        or int(stdin_json.get("loop_count", 0) or 0) > 0
    )
    cmd = ev.command or str(stdin_json.get("command") or "")
    if not cmd and isinstance(stdin_json.get("toolArgs"), Mapping):
        cmd = str(stdin_json["toolArgs"].get("command") or "")
    return HookEvent(
        event=ev.event,
        tool_name=ev.tool_name or str(stdin_json.get("toolName") or ""),
        command=cmd,
        edited_paths=ev.edited_paths,
        session_id=ev.session_id,
        workspace_roots=ev.workspace_roots,
        loop_active=loop_active,
        host_version=str(
            env.get("CURSOR_VERSION")
            or env.get("GEMINI_CLI_VERSION")
            or env.get("DROID_VERSION")
            or ev.host_version
        ),
    )


def _render_copilot(result: HookResult) -> tuple[str, int]:
    if result.decision == "deny":
        return json.dumps({"permissionDecision": "deny", "reason": result.reason or result.message}), 0
    return json.dumps({"permissionDecision": "allow"}), 0


def _render_decision(result: HookResult, *, allow_word: str = "allow") -> tuple[str, int]:
    if result.decision == "deny":
        return json.dumps({"decision": "deny", "reason": result.reason or result.message}), 0
    if result.event == "stop":
        return json.dumps({"decision": "continue", "message": result.message}), 0
    return json.dumps({"decision": allow_word, "message": result.message}), 0


def _render_kiro(result: HookResult) -> tuple[str, int]:
    if result.decision == "deny":
        return (result.reason or result.message or "Blocked by secfoo"), 2
    return (result.message or ""), 0


def parse_for_host(host: str, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    if host == "claude":
        return claude.parse(stdin_json, env)
    if host == "kiro":
        return kiro.parse(stdin_json, env)
    if host == "cline":
        return cline.parse(stdin_json, env)
    elif host == "opencode":
        return opencode.parse(stdin_json, env)
    elif host == "droid":
        return droid.parse(stdin_json, env)
    elif host == "devin":
        return devin.parse(stdin_json, env)
    elif host == "gemini":
        return gemini_cli.parse(stdin_json, env)
    if host in ("antigravity", "agy"):
        return antigravity.parse(stdin_json, env)
    elif host == "codex":
        return codex.parse(stdin_json, env)
    elif host == "copilot":
        return copilot.parse(stdin_json, env)
    elif host in ("cursor", "grok-build"):
        return grok_build.parse(stdin_json, env)
    return _parse_generic(stdin_json, env)


def render_for_host(host: str, result: HookResult) -> tuple[str, int]:
    if host == "claude":
        return claude.render(result)
    if host == "opencode":
        return opencode.render(result)
    if host == "droid":
        return droid.render(result)
    if host == "devin":
        return devin.render(result)
    if host == "codex":
        return codex.render(result)
    if host in ("cursor", "grok-build"):
        return grok_build.render(result)
    if host == "copilot":
        return copilot.render(result)
    if host == "gemini":
        return gemini_cli.render(result)
    if host in ("antigravity", "agy"):
        return antigravity.render(result)
    if host == "kiro":
        return kiro.render(result)
    if host == "cline":
        return cline.render(result)
    return claude.render(result)
