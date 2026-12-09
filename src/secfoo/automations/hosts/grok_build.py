"""Grok Build (formerly Cursor) hook host adapter (#244)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "beforeShellExecution": "pre_shell",
    "preToolUse": "pre_shell",
    "PreToolUse": "pre_shell",
    "afterFileEdit": "post_edit",
    "PostToolUse": "post_edit",
    "stop": "stop",
    "Stop": "stop",
    "sessionStart": "session_start",
    "SessionStart": "session_start",
    "sessionEnd": "session_end",
    "SessionEnd": "session_end",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Grok Build / Cursor hook stdin JSON, stripping PII (`user_email`, `transcript_path`)."""
    raw_event = str(stdin_json.get("hook_event_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")

    command = str(stdin_json.get("command") or "")
    tool_input = stdin_json.get("tool_input")
    if not command and isinstance(tool_input, Mapping):
        command = str(tool_input.get("command") or "")

    edited: list[str] = []
    for key in ("file_path", "path", "target_file"):
        val = stdin_json.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
        elif isinstance(tool_input, Mapping):
            nested = tool_input.get(key)
            if isinstance(nested, str) and nested.strip():
                edited.append(nested.strip())

    roots: list[str] = []
    if env.get("CURSOR_PROJECT_DIR"):
        roots.append(str(env["CURSOR_PROJECT_DIR"]))
    if isinstance(stdin_json.get("workspace_roots"), list):
        roots.extend(str(r) for r in stdin_json["workspace_roots"] if isinstance(r, str) and r)
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    try:
        loop_count = int(stdin_json.get("loop_count", 0) or 0)
    except (TypeError, ValueError):
        # A malformed loop_count must not crash the hook; treat it as a loop.
        loop_count = 1
    status = str(stdin_json.get("status") or "completed").lower()
    # Cloud/desktop stop hooks only act on completed turns and respect loop_count.
    loop_active = loop_count > 0 or (norm_event == "stop" and status != "completed")

    return HookEvent(
        event=norm_event,
        tool_name=str(stdin_json.get("tool_name") or stdin_json.get("toolName") or ""),
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("conversation_id") or stdin_json.get("session_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=loop_active,
        host_version=str(stdin_json.get("cursor_version") or env.get("CURSOR_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult into Grok Build / Cursor JSON output."""
    if result.event == "session_start" and (result.message or result.reason):
        return json.dumps({"additional_context": result.message or result.reason}), 0

    if result.decision == "deny":
        msg = result.reason or result.message
        if result.event == "stop":
            prefixed = msg if msg.startswith("[secfoo]") else f"[secfoo] {msg}"
            return json.dumps({"followup_message": prefixed}), 0
        return (
            json.dumps(
                {
                    "permission": "deny",
                    "user_message": msg,
                    "agent_message": msg,
                }
            ),
            0,
        )

    if result.message:
        if result.event == "stop":
            prefixed = result.message if result.message.startswith("[secfoo]") else f"[secfoo] {result.message}"
            return json.dumps({"followup_message": prefixed}), 0
        return json.dumps({"permission": "allow", "user_message": result.message, "agent_message": result.message}), 0

    return json.dumps({"permission": "allow"}), 0
