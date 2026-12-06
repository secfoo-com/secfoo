"""Kiro IDE and CLI hook host adapter (#251)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "PreToolUse": "pre_shell",
    "preToolUse": "pre_shell",
    "PostToolUse": "post_edit",
    "postToolUse": "post_edit",
    "FileSave": "file_save",
    "PostFileSave": "file_save",
    "fileSave": "file_save",
    "AgentStop": "stop",
    "agentStop": "stop",
    "SessionStart": "session_start",
    "sessionStart": "session_start",
    "SessionEnd": "session_end",
    "sessionEnd": "session_end",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Kiro hook payload."""
    raw_event = str(stdin_json.get("trigger") or stdin_json.get("hook_event_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")
    tool_name = str(stdin_json.get("tool_name") or stdin_json.get("toolName") or "")

    tool_input = stdin_json.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = {}

    command = str(tool_input.get("command") or stdin_json.get("command") or "")
    edited: list[str] = []
    for key in ("file_path", "filePath", "path", "target_file"):
        val = tool_input.get(key) or stdin_json.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
    if isinstance(stdin_json.get("files"), list):
        edited.extend(str(p) for p in stdin_json["files"] if isinstance(p, str))

    roots: list[str] = []
    if env.get("KIRO_PROJECT_DIR"):
        roots.append(str(env["KIRO_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("session_id") or stdin_json.get("sessionId") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=bool(stdin_json.get("stop_hook_active", False)),
        host_version=str(env.get("KIRO_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult for Kiro (exit 2 blocks PreToolUse; stdout feeds agent context)."""
    if result.decision == "deny":
        reason = result.reason or result.message or "Blocked by secfoo"
        if result.event == "pre_shell":
            return reason, 2
        return reason, 0
    return (result.message or result.reason or ""), 0
