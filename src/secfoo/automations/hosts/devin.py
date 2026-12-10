"""Devin Local (and legacy Windsurf Cascade) hook host adapter (#248)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "PreToolUse": "pre_shell",
    "PostToolUse": "post_edit",
    "PermissionRequest": "permission_request",
    "UserPromptSubmit": "user_prompt_submit",
    "Stop": "stop",
    "PostCompaction": "post_compaction",
    "SessionStart": "session_start",
    "SessionEnd": "session_end",
    # Legacy Windsurf Cascade event names
    "pre_run_command": "pre_shell",
    "post_run_command": "post_shell",
    "pre_write_code": "pre_edit",
    "post_write_code": "post_edit",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Devin Local or legacy Windsurf Cascade hook payload."""
    raw_event = str(stdin_json.get("hook_event_name") or stdin_json.get("agent_action_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")
    tool_name = str(stdin_json.get("tool_name") or "")

    tool_input = stdin_json.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = stdin_json.get("tool_info")
    if not isinstance(tool_input, Mapping):
        tool_input = {}

    command = str(tool_input.get("command") or tool_input.get("command_line") or "")
    edited: list[str] = []
    for key in ("file_path", "path", "target_file"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
    if isinstance(tool_input.get("paths"), list):
        edited.extend(str(p) for p in tool_input["paths"] if isinstance(p, str))

    roots: list[str] = []
    if env.get("DEVIN_PROJECT_DIR"):
        roots.append(str(env["DEVIN_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("session_id") or stdin_json.get("trajectory_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=bool(stdin_json.get("stop_hook_active", False)),
        host_version=str(env.get("DEVIN_VERSION") or env.get("WINDSURF_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult for Devin Local (exit 2 blocks PreToolUse/SessionStart)."""
    if result.decision == "deny":
        reason = result.reason or result.message or "Blocked by secfoo"
        if result.event == "stop":
            return json.dumps({"decision": "block", "reason": reason}), 0
        return reason, 2

    if result.event in ("session_start", "post_edit") and (result.message or result.reason):
        return json.dumps({"additionalContext": result.message or result.reason}), 0

    return "", 0
