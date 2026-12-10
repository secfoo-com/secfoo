"""Gemini CLI hook host adapter (#247)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "BeforeTool": "pre_shell",
    "AfterTool": "post_edit",
    "AfterAgent": "stop",
    "SessionStart": "session_start",
    "SessionEnd": "session_end",
    "BeforeAgent": "before_agent",
    "Notification": "notification",
    "PreCompress": "pre_compact",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Gemini CLI hook payload."""
    raw_event = str(stdin_json.get("hook_event_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")
    tool_name = str(stdin_json.get("tool_name") or "")
    tool_input = stdin_json.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = {}

    command = str(tool_input.get("command") or "")
    edited: list[str] = []
    for key in ("file_path", "path", "target_file"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
    if isinstance(tool_input.get("paths"), list):
        edited.extend(str(p) for p in tool_input["paths"] if isinstance(p, str))

    roots: list[str] = []
    if env.get("GEMINI_PROJECT_DIR"):
        roots.append(str(env["GEMINI_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    loop_active = bool(stdin_json.get("stop_hook_active", False)) or bool(stdin_json.get("retry_active", False))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("session_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=loop_active,
        host_version=str(env.get("GEMINI_CLI_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult into Gemini CLI hook JSON."""
    if result.event == "post_edit":
        # AfterTool deny hides tool output in Gemini CLI; never block AfterTool.
        payload: dict[str, Any] = {"decision": "allow"}
        if result.message or result.reason:
            payload["additionalContext"] = result.message or result.reason
        return json.dumps(payload), 0

    if result.event == "session_start":
        if result.message or result.reason:
            return json.dumps({"additionalContext": result.message or result.reason}), 0
        return "", 0

    if result.decision == "deny":
        return json.dumps({"decision": "deny", "reason": result.reason or result.message}), 0

    if result.event == "pre_shell":
        return json.dumps({"decision": "allow"}), 0

    return "", 0
