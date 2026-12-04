"""Devin (Local/Desktop ex-Windsurf + Automations) host adapter (#248)."""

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
    "Stop": "turn_end",
    "SessionStart": "session_start",
    "SessionEnd": "session_end",
}


class DevinHostAdapter(HostHookAdapter):
    host_id = "devin"
    display_name = "Devin"
    default_timeout_seconds = 120  # Devin documents no default timeout -> always explicit
    supports_async = False
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.config/devin/config.json",
        "project": ".devin/hooks.v1.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("DEVIN_SESSION_ID") or env.get("DEVIN_HOME") or env.get("WINDSURF_SESSION_ID"):
            score += 75
        if stdin_json.get("devin_version") or stdin_json.get("cascade_version"):
            score += 40
        if stdin_json.get("hook_event_name") in _EVENT_MAP and score > 0:
            score += 20
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = str(stdin_json.get("hook_event_name") or "").strip()
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_input = stdin_json.get("tool_input") if isinstance(stdin_json.get("tool_input"), Mapping) else {}
        command = first_existing_str(tool_input, "command") or first_existing_str(stdin_json, "command")
        paths: list[str] = []
        for k in ("file_path", "path", "filePath"):
            v = tool_input.get(k) or stdin_json.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        roots = safe_cwd_from_env(env, "DEVIN_WORKSPACE", "CLAUDE_PROJECT_DIR")
        cwd = first_existing_str(stdin_json, "cwd")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=first_existing_str(stdin_json, "tool_name"),
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "session_id", "cascade_id"),
            workspace_roots=tuple(roots),
            loop_active=False,  # No stop_hook_active in Devin docs; engine enforces hash+count guard
            host_version=first_existing_str(stdin_json, "devin_version")
            or first_existing_str(env, "DEVIN_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.event == "pre_shell":
            if decision.decision == "deny":
                # Devin blocks PreToolUse with exit code 2 + reason (#248)
                return (msg or "Blocked by secfoo commit-guard."), 2
            return "", 0
        out: dict[str, Any] = {}
        if decision.cloud_notice:
            out["systemMessage"] = decision.cloud_notice
        if decision.event == "turn_end" and decision.decision == "followup":
            out["decision"] = "block"
            out["reason"] = msg or "secfoo turn-review found high-severity issues to fix."
        elif decision.event in {"post_edit", "session_start", "file_save"}:
            ctx = decision.additional_context or decision.agent_message
            if ctx:
                out["additionalContext"] = ctx
        if not out:
            return "", 0
        return json.dumps(out), 0
