"""Cline hook adapter (#251)."""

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
    "PreToolUse": "pre_shell",
    "PostToolUse": "post_edit",
    "TaskComplete": "turn_end",
    "TaskCancel": "session_end",
    "TaskStart": "session_start",
    "TaskResume": "session_start",
    "UserPromptSubmit": "turn_end",
}


class ClineHostAdapter(HostHookAdapter):
    host_id = "cline"
    display_name = "Cline"
    default_timeout_seconds = 60
    supports_async = True
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/Documents/Cline/Hooks",
        "project": ".clinerules/hooks",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("CLINE_TASK_ID") or env.get("CLINE_VERSION") or stdin_json.get("clineVersion"):
            score += 60
        if isinstance(stdin_json.get("preToolUse"), Mapping) or isinstance(stdin_json.get("postToolUse"), Mapping):
            score += 50
        if isinstance(stdin_json.get("taskMetadata"), Mapping):
            score += 35
        ev = first_existing_str(stdin_json, "hookName", "hook_event_name") or ""
        if ev in {"TaskComplete", "TaskCancel", "TaskStart", "TaskResume"}:
            score += 45
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = first_existing_str(stdin_json, "hookName", "hook_event_name", "event") or ""
        if not raw_event:
            if isinstance(stdin_json.get("preToolUse"), Mapping):
                raw_event = "PreToolUse"
            elif isinstance(stdin_json.get("postToolUse"), Mapping):
                raw_event = "PostToolUse"
            elif isinstance(stdin_json.get("taskComplete"), Mapping):
                raw_event = "TaskComplete"
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")

        # Handle both official (.toolName) and mirror (.tool) Cline payload shapes
        tool_block_raw = stdin_json.get("preToolUse") or stdin_json.get("postToolUse") or stdin_json.get("toolUse")
        tool_block = tool_block_raw if isinstance(tool_block_raw, Mapping) else {}
        tool_name = first_existing_str(tool_block, "toolName", "tool") or first_existing_str(stdin_json, "toolName", "tool")

        params_raw = tool_block.get("parameters") or tool_block.get("toolInput") or stdin_json.get("parameters")
        params = params_raw if isinstance(params_raw, Mapping) else {}
        command = first_existing_str(params, "command", "cmd") or first_existing_str(stdin_json, "command")

        paths: list[str] = []
        for key in ("path", "file_path", "filePath", "target_file"):
            val = params.get(key) or stdin_json.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
        if isinstance(stdin_json.get("edited_paths"), list):
            paths.extend(str(p) for p in stdin_json["edited_paths"] if isinstance(p, str) and p.strip())

        task_meta = stdin_json.get("taskMetadata") if isinstance(stdin_json.get("taskMetadata"), Mapping) else {}
        session_id = first_existing_str(task_meta, "taskId", "id") or first_existing_str(stdin_json, "taskId", "session_id")

        roots = safe_cwd_from_env(env, "CLINE_WORKSPACE_ROOT")
        ws_list = stdin_json.get("workspaceRoots") or task_meta.get("workspaceRoots")
        if isinstance(ws_list, list):
            for entry in reversed(ws_list):
                if isinstance(entry, str) and entry.strip() and entry not in roots:
                    roots.insert(0, entry.strip())
        cwd = first_existing_str(stdin_json, "cwd", "workspaceRoot")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=tool_name,
            command=command,
            edited_paths=tuple(dict.fromkeys(paths)),
            session_id=session_id,
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("loop_active", False)),
            host_version=first_existing_str(stdin_json, "clineVersion", "version")
            or first_existing_str(env, "CLINE_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        msg = decision.agent_message or decision.reason or decision.user_message
        out: dict[str, Any] = {}

        if decision.decision == "deny":
            out = {
                "cancel": True,
                "contextModification": decision.additional_context or msg or "",
                "errorMessage": msg or "Blocked by secfoo commit-guard.",
            }
        elif decision.decision == "followup":
            out = {
                "cancel": False,
                "contextModification": msg or "secfoo turn-review found security issues to fix.",
            }
        elif decision.additional_context or msg:
            out = {
                "cancel": False,
                "contextModification": decision.additional_context or msg,
            }
        elif decision.cloud_notice:
            out = {
                "cancel": False,
                "contextModification": decision.cloud_notice,
            }

        if not out:
            return "", 0
        return json.dumps(out), 0
