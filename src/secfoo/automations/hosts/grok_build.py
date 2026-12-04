"""Grok Build (formerly Cursor) host adapter (#244)."""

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
    "beforeShellExecution": "pre_shell",
    "preToolUse": "pre_shell",
    "afterFileEdit": "post_edit",
    "stop": "turn_end",
    "sessionStart": "session_start",
    "sessionEnd": "session_end",
}


class GrokBuildHostAdapter(HostHookAdapter):
    host_id = "grok-build"
    display_name = "Grok Build (Cursor)"
    default_timeout_seconds = 60
    supports_async = False
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.cursor/hooks.json",
        "project": ".cursor/hooks.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("CURSOR_VERSION") or stdin_json.get("cursor_version"):
            score += 75
        if env.get("CURSOR_PROJECT_DIR"):
            score += 40
        raw_ev = str(stdin_json.get("hook_event_name") or stdin_json.get("event") or "")
        if raw_ev in _EVENT_MAP and ("beforeShellExecution" == raw_ev or "afterFileEdit" == raw_ev):
            score += 30
        if "conversation_id" in stdin_json or "loop_count" in stdin_json or "user_email" in stdin_json:
            score += 20
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = str(stdin_json.get("hook_event_name") or stdin_json.get("event") or "").strip()
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_input = stdin_json.get("tool_input") if isinstance(stdin_json.get("tool_input"), Mapping) else {}
        command = first_existing_str(stdin_json, "command") or first_existing_str(tool_input, "command")

        paths: list[str] = []
        for k in ("file_path", "path", "filePath"):
            v = stdin_json.get(k) or tool_input.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        if isinstance(stdin_json.get("edits"), list):
            for ed in stdin_json["edits"]:
                if isinstance(ed, Mapping) and isinstance(ed.get("path"), str):
                    paths.append(ed["path"].strip())

        roots = []
        if isinstance(stdin_json.get("workspace_roots"), list):
            roots.extend(str(r) for r in stdin_json["workspace_roots"] if isinstance(r, str) and r.strip())
        for er in safe_cwd_from_env(env, "CURSOR_PROJECT_DIR", "CLAUDE_PROJECT_DIR"):
            if er not in roots:
                roots.append(er)

        loop_count_raw = stdin_json.get("loop_count", 0)
        loop_count = int(loop_count_raw) if isinstance(loop_count_raw, (int, float)) else 0

        # Strictly drop `user_email` and `transcript_path` (#241, #244): never stored or forwarded.
        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=first_existing_str(stdin_json, "tool_name"),
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "conversation_id", "session_id"),
            workspace_roots=tuple(roots),
            loop_active=loop_count >= 2,
            loop_count=loop_count,
            host_version=first_existing_str(stdin_json, "cursor_version") or first_existing_str(env, "CURSOR_VERSION"),
            raw_event=raw_event or None,
            turn_status=first_existing_str(stdin_json, "status"),
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        out: dict[str, Any] = {}
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.event == "pre_shell":
            if decision.decision == "deny":
                out = {
                    "permission": "deny",
                    "user_message": decision.user_message or "Blocked by secfoo commit-guard.",
                    "agent_message": msg or "Blocked by secfoo commit-guard.",
                }
            else:
                out = {"permission": "allow"}
                if decision.cloud_notice:
                    out["user_message"] = decision.cloud_notice
        elif decision.event == "turn_end" and decision.decision == "followup":
            out = {"followup_message": f"[secfoo turn-review] {msg}".strip()}
        elif decision.event == "session_start" and decision.additional_context:
            out = {"additional_context": decision.additional_context}

        if not out:
            return "", 0
        return json.dumps(out), 0
