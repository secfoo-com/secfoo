"""Cline hook host adapter (#251)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.base import HookEvent, HookResult

_EVENT_MAP = {
    "PreToolUse": "pre_shell",
    "PostToolUse": "post_edit",
    "TaskComplete": "stop",
    "TaskCancel": "session_end",
    "UserPromptSubmit": "user_prompt_submit",
}


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Cline hook payload (supporting both toolName and tool sample variants)."""
    raw_event = str(stdin_json.get("hookName") or stdin_json.get("hook_event_name") or "")
    norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "unknown")

    nested = stdin_json.get("preToolUse") or stdin_json.get("postToolUse") or {}
    if not isinstance(nested, Mapping):
        nested = {}

    tool_name = str(nested.get("toolName") or nested.get("tool") or stdin_json.get("toolName") or "")
    params = nested.get("parameters")
    if not isinstance(params, Mapping):
        params = {}

    command = str(params.get("command") or stdin_json.get("command") or "")
    edited: list[str] = []
    for key in ("path", "file_path", "target_file"):
        val = params.get(key) or stdin_json.get(key)
        if isinstance(val, str) and val.strip():
            edited.append(val.strip())

    task_meta = stdin_json.get("taskMetadata")
    session_id = ""
    if isinstance(task_meta, Mapping):
        session_id = str(task_meta.get("taskId") or "")
    if not session_id:
        session_id = str(stdin_json.get("taskId") or "")

    roots: list[str] = []
    if env.get("CLINE_PROJECT_DIR"):
        roots.append(str(env["CLINE_PROJECT_DIR"]))
    if isinstance(stdin_json.get("cwd"), str) and stdin_json["cwd"]:
        roots.append(str(stdin_json["cwd"]))

    return HookEvent(
        event=norm_event,
        tool_name=tool_name,
        command=command,
        edited_paths=tuple(dict.fromkeys(edited)),
        session_id=session_id,
        workspace_roots=tuple(dict.fromkeys(roots)),
        loop_active=bool(stdin_json.get("stop_hook_active", False)),
        host_version=str(env.get("CLINE_VERSION") or ""),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult into Cline hook JSON (`cancel: true` or `contextModification`)."""
    if result.decision == "deny":
        reason = result.reason or result.message or "Blocked by secfoo"
        if result.event in ("pre_shell", "post_edit"):
            return json.dumps({"cancel": True, "errorMessage": reason}), 0
        return json.dumps({"contextModification": reason}), 0

    if result.message or result.reason:
        return json.dumps({"contextModification": result.message or result.reason}), 0
    return json.dumps({"cancel": False}), 0
