"""Kiro IDE & CLI V3 host adapter (#251)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, ClassVar

from secfoo.automations.hosts.base import (
    HookDecision,
    HookEvent,
    HostHookAdapter,
    first_existing_str,
    safe_cwd_from_env,
)

_EVENT_MAP = {
    "Pre Tool Use": "pre_shell",
    "PreToolUse": "pre_shell",
    "pre_tool_use": "pre_shell",
    "Post Tool Use": "post_edit",
    "PostToolUse": "post_edit",
    "post_tool_use": "post_edit",
    "File Save": "file_save",
    "FileSave": "file_save",
    "PostFileSave": "file_save",
    "file_save": "file_save",
    "File Create": "file_save",
    "FileCreate": "file_save",
    "Agent Stop": "turn_end",
    "AgentStop": "turn_end",
    "agent_stop": "turn_end",
    "Session Start": "session_start",
    "SessionStart": "session_start",
    "session_start": "session_start",
    "Session End": "session_end",
    "SessionEnd": "session_end",
    "session_end": "session_end",
    "Permission Request": "pre_shell",
    "PermissionRequest": "pre_shell",
}


class KiroHostAdapter(HostHookAdapter):
    host_id = "kiro"
    display_name = "Kiro"
    default_timeout_seconds = 60
    supports_async = True
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.kiro/hooks",
        "project": ".kiro/hooks",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("KIRO") or env.get("KIRO_VERSION") or env.get("KIRO_PROJECT_DIR") or stdin_json.get("kiro_version"):
            score += 65
        trigger = first_existing_str(stdin_json, "trigger", "hookEventName", "hook_event_name") or ""
        if trigger in {"Pre Tool Use", "Post Tool Use", "File Save", "FileSave", "PostFileSave", "Agent Stop", "AgentStop"}:
            score += 45
        elif trigger in _EVENT_MAP:
            score += 20
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = first_existing_str(stdin_json, "trigger", "hookEventName", "hook_event_name", "event") or ""
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_name = first_existing_str(stdin_json, "toolName", "tool_name", "tool")

        ti_raw = stdin_json.get("toolInput") or stdin_json.get("tool_input") or stdin_json.get("input")
        ti = ti_raw if isinstance(ti_raw, Mapping) else {}
        command = first_existing_str(ti, "command", "cmd") or first_existing_str(stdin_json, "command")

        paths: list[str] = []
        for key in ("filePath", "file_path", "path", "targetFile"):
            val = ti.get(key) or stdin_json.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
        for list_key in ("files", "paths", "edited_paths"):
            vals = ti.get(list_key) or stdin_json.get(list_key)
            if isinstance(vals, list):
                paths.extend(str(v) for v in vals if isinstance(v, str) and v.strip())

        roots = safe_cwd_from_env(env, "KIRO_PROJECT_DIR")
        ws_roots = stdin_json.get("workspaceRoots") or stdin_json.get("workspace_roots")
        if isinstance(ws_roots, list):
            for entry in reversed(ws_roots):
                if isinstance(entry, str) and entry.strip() and entry not in roots:
                    roots.insert(0, entry.strip())
        for key in ("workspaceRoot", "cwd"):
            val = first_existing_str(stdin_json, key)
            if val and val not in roots:
                roots.insert(0, val)

        loop_count_raw = stdin_json.get("loop_count", 0)
        loop_count = loop_count_raw if isinstance(loop_count_raw, int) else 0

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=tool_name,
            command=command,
            edited_paths=tuple(dict.fromkeys(paths)),
            session_id=first_existing_str(stdin_json, "sessionId", "session_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("agentStopActive") or stdin_json.get("stop_hook_active") or stdin_json.get("loop_active", False)),
            loop_count=loop_count,
            host_version=first_existing_str(stdin_json, "kiro_version", "version")
            or first_existing_str(env, "KIRO_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.event == "pre_shell" and decision.decision == "deny":
            return json.dumps({"decision": "deny", "reason": msg or "Blocked by secfoo commit-guard."}), 2

        context_parts = [p for p in (decision.additional_context or msg, decision.cloud_notice) if p]
        if not context_parts:
            return "", 0
        # Exit 0 stdout is injected into Kiro agent context
        return "\n".join(context_parts), 0
