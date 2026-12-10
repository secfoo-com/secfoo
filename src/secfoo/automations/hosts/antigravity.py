"""Antigravity (`agy`) hook host adapter (#247)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "PreToolUse": "pre_shell",
    "PostToolUse": "post_edit",
    "PreInvocation": "pre_invocation",
    "PostInvocation": "post_invocation",
    "Stop": "stop",
    "SessionStart": "session_start",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Antigravity (`agy`) hook payload."""
    raw_event = str(stdin_json.get("hook_event_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")
    tool_name = str(stdin_json.get("tool_name") or "")
    tool_input = stdin_json.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = {}

    command = str(tool_input.get("CommandLine") or tool_input.get("command") or "")
    edited: list[str] = []
    for key in ("TargetFile", "file_path", "path", "target_file"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
    if isinstance(tool_input.get("paths"), list):
        edited.extend(str(p) for p in tool_input["paths"] if isinstance(p, str))

    roots: list[str] = []
    if env.get("AGY_PROJECT_DIR"):
        roots.append(str(env["AGY_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    loop_active = bool(stdin_json.get("continuationActive", False)) or bool(stdin_json.get("stop_hook_active", False))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("session_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=loop_active,
        host_version=str(env.get("AGY_VERSION") or env.get("ANTIGRAVITY_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult into Antigravity (`agy`) hook JSON."""
    if result.event == "session_start":
        if result.message or result.reason:
            return (
                json.dumps(
                    {
                        "injectSteps": [
                            {
                                "title": "secfoo findings",
                                "status": "pending",
                                "note": result.message or result.reason,
                            }
                        ]
                    }
                ),
                0,
            )
        return "", 0

    if result.event == "post_edit":
        return json.dumps({"decision": "allow"}), 0

    if result.event == "stop":
        if result.decision == "deny":
            return json.dumps({"decision": "continue", "reason": result.reason or result.message}), 0
        return "", 0

    if result.decision == "deny":
        return json.dumps({"decision": "deny", "reason": result.reason or result.message}), 0

    if result.event == "pre_shell":
        return json.dumps({"decision": "allow"}), 0

    return "", 0
