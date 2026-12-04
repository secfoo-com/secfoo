"""OpenCode host adapter for TS plugin hooks (#250)."""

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
    "tool.execute.before": "pre_shell",
    "execute.before": "pre_shell",
    "permission.evaluate": "pre_shell",
    "evaluate": "pre_shell",
    "shell.create.before": "pre_shell",
    "create.before": "pre_shell",
    "tool.execute.after": "post_edit",
    "execute.after": "post_edit",
    "file.edited": "post_edit",
    "session.created": "session_start",
    "session.start": "session_start",
    "session.idle": "turn_end",
    "session.complete": "turn_end",
    "session.deleted": "session_end",
    "session.end": "session_end",
    "pre_shell": "pre_shell",
    "post_edit": "post_edit",
    "turn_end": "turn_end",
    "session_start": "session_start",
    "session_end": "session_end",
}


class OpenCodeHostAdapter(HostHookAdapter):
    host_id = "opencode"
    display_name = "OpenCode"
    default_timeout_seconds = 60
    supports_async = True
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.config/opencode/plugins/secfoo.ts",
        "project": ".opencode/plugins/secfoo.ts",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if (
            env.get("OPENCODE")
            or env.get("OPENCODE_CLIENT")
            or env.get("OPENCODE_SERVER_URL")
            or stdin_json.get("plugin_source") == "opencode"
            or stdin_json.get("opencode_version")
        ):
            score += 60
        raw_ev = first_existing_str(stdin_json, "hook", "event", "hook_event_name") or ""
        if raw_ev in _EVENT_MAP and ("." in raw_ev or "sessionID" in stdin_json):
            score += 30
        if "sessionID" in stdin_json:
            score += 10
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = first_existing_str(stdin_json, "hook", "event", "hook_event_name") or ""
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_name = first_existing_str(stdin_json, "tool", "tool_name")

        args_raw = stdin_json.get("args") or stdin_json.get("input") or stdin_json.get("tool_input")
        args = args_raw if isinstance(args_raw, Mapping) else {}
        command = first_existing_str(args, "command", "cmd") or first_existing_str(stdin_json, "command")

        paths: list[str] = []
        for key in ("filePath", "file_path", "path", "target_file"):
            val = args.get(key) or stdin_json.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
        for list_key in ("paths", "edited_paths"):
            vals = args.get(list_key) or stdin_json.get(list_key)
            if isinstance(vals, list):
                paths.extend(str(item) for item in vals if isinstance(item, str) and item.strip())

        roots = safe_cwd_from_env(env, "OPENCODE_PROJECT_DIR")
        ws_list = stdin_json.get("workspaceRoots") or stdin_json.get("workspace_roots")
        if isinstance(ws_list, list):
            for entry in reversed(ws_list):
                if isinstance(entry, str) and entry.strip() and entry not in roots:
                    roots.insert(0, entry.strip())
        for dir_key in ("directory", "cwd", "worktree"):
            dir_val = first_existing_str(stdin_json, dir_key)
            if dir_val and dir_val not in roots:
                roots.insert(0, dir_val)

        loop_count_raw = stdin_json.get("loop_count", 0)
        loop_count = loop_count_raw if isinstance(loop_count_raw, int) else 0

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=tool_name,
            command=command,
            edited_paths=tuple(dict.fromkeys(paths)),
            session_id=first_existing_str(stdin_json, "sessionID", "session_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("loop_active", False)),
            loop_count=loop_count,
            host_version=first_existing_str(stdin_json, "opencode_version", "version")
            or first_existing_str(env, "OPENCODE_VERSION"),
            raw_event=raw_event or None,
            turn_status=first_existing_str(stdin_json, "status", "turn_status"),
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        msg = decision.agent_message or decision.reason or decision.user_message
        payload: dict[str, Any] = {}

        if decision.decision == "deny":
            payload["decision"] = "deny"
            payload["action"] = "throw"
            payload["reason"] = msg or "Blocked by secfoo commit-guard."
        elif decision.decision == "followup":
            payload["decision"] = "followup"
            payload["action"] = "prompt"
            payload["message"] = msg or "secfoo turn-review found security issues to fix."
        elif decision.additional_context or msg:
            payload["decision"] = "context"
            payload["action"] = "synthetic" if decision.event == "session_start" else "prompt"
            payload["additionalContext"] = decision.additional_context or msg

        if decision.cloud_notice:
            payload["cloudNotice"] = decision.cloud_notice

        if not payload:
            return "", 0
        return json.dumps(payload), 0
