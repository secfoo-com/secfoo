"""OpenCode plugin hook host adapter (#250)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "execute.before": "pre_shell",
    "tool.execute.before": "pre_shell",
    "execute.after": "post_edit",
    "tool.execute.after": "post_edit",
    "session.idle": "stop",
    "session.complete": "stop",
    "session.created": "session_start",
    "session.start": "session_start",
    "permission.evaluate": "permission_request",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse JSON event sent by the OpenCode TypeScript plugin."""
    raw_event = str(stdin_json.get("hook_event_name") or stdin_json.get("event") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")

    tool_name = str(stdin_json.get("tool") or stdin_json.get("tool_name") or "")
    args = stdin_json.get("args")
    if not isinstance(args, Mapping):
        args = stdin_json.get("tool_input")
    if not isinstance(args, Mapping):
        args = {}

    command = str(args.get("command") or "")
    edited: list[str] = []
    for key in ("filePath", "file_path", "path", "target_file"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())

    roots: list[str] = []
    if env.get("OPENCODE_PROJECT_DIR"):
        roots.append(str(env["OPENCODE_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("sessionID") or stdin_json.get("session_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=bool(stdin_json.get("stop_hook_active", False)),
        host_version=str(env.get("OPENCODE_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult as a JSON directive for the OpenCode TS plugin."""
    if result.decision == "deny":
        reason = result.reason or result.message or "Blocked by secfoo"
        if result.event == "stop":
            return json.dumps({"action": "prompt", "text": reason}), 0
        return json.dumps({"action": "deny", "reason": reason}), 0

    if result.event in ("session_start", "post_edit") and (result.message or result.reason):
        return json.dumps({"action": "synthetic", "text": result.message or result.reason}), 0

    return json.dumps({"action": "allow"}), 0
