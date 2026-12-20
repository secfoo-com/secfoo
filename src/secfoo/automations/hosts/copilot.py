"""GitHub Copilot (CLI, VS Code, and cloud agent) hook host adapter (#245)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "preToolUse": "pre_shell",
    "PreToolUse": "pre_shell",
    "postToolUse": "post_edit",
    "PostToolUse": "post_edit",
    "agentStop": "stop",
    "subagentStop": "stop",
    "Stop": "stop",
    "SubagentStop": "stop",
    "sessionStart": "session_start",
    "SessionStart": "session_start",
    "sessionEnd": "session_end",
    "SessionEnd": "session_end",
}


def _extract_tool_args(stdin_json: Mapping[str, Any]) -> Mapping[str, Any]:
    for key in ("toolArgs", "tool_args", "tool_input"):
        raw = stdin_json.get(key)
        if isinstance(raw, Mapping):
            return raw
        if isinstance(raw, str) and raw.strip():
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, Mapping):
                    return parsed
            except json.JSONDecodeError:
                # Ignore malformed toolArgs JSON and fall through to next candidate key.
                continue
    return {}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Copilot CLI / VS Code hook payload."""
    raw_event = str(stdin_json.get("hook_event_name") or stdin_json.get("hookEventName") or "")
    if raw_event:
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower())
    elif "toolResult" in stdin_json:
        # camelCase payloads carry no event name; a result means the tool already ran.
        norm_event = "post_edit"
    elif "toolName" in stdin_json:
        norm_event = "pre_shell"
    else:
        norm_event = "unknown"

    tool_args = _extract_tool_args(stdin_json)
    command = str(tool_args.get("command") or stdin_json.get("command") or "")

    edited: list[str] = []
    for key in ("file_path", "path", "target_file", "filePath"):
        val = tool_args.get(key) or stdin_json.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())
    if isinstance(tool_args.get("paths"), list):
        edited.extend(str(p) for p in tool_args["paths"] if isinstance(p, str))

    roots: list[str] = []
    if env.get("COPILOT_PROJECT_DIR"):
        roots.append(str(env["COPILOT_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    loop_active = bool(stdin_json.get("continuationActive", False)) or bool(stdin_json.get("stop_hook_active", False))

    return HookEvent(
        event=norm_event,
        tool_name=str(stdin_json.get("toolName") or stdin_json.get("tool_name") or ""),
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=str(stdin_json.get("sessionId") or stdin_json.get("session_id") or ""),
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=loop_active,
        host_version=str(env.get("COPILOT_CLI_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult into GitHub Copilot hook JSON."""
    if result.event in ("session_start", "post_edit") and (result.message or result.reason):
        return json.dumps({"additionalContext": result.message or result.reason}), 0

    if result.decision == "deny":
        reason = result.reason or result.message
        if result.event == "stop":
            return json.dumps({"decision": "block", "reason": reason}), 0
        return json.dumps({"permissionDecision": "deny", "permissionDecisionReason": reason}), 0

    if result.event == "pre_shell":
        return json.dumps({"permissionDecision": "allow"}), 0
    return "", 0
