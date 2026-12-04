"""OpenAI Codex CLI and Desktop/Web host adapter (#246)."""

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
    "SubagentStop": "turn_end",
    "SessionStart": "session_start",
    "SessionEnd": "session_end",
}


class CodexHostAdapter(HostHookAdapter):
    host_id = "codex"
    display_name = "OpenAI Codex"
    default_timeout_seconds = 600
    supports_async = True
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "$CODEX_HOME/hooks.json",
        "project": ".codex/hooks.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("CODEX_HOME") or env.get("CODEX_SANDBOX") or env.get("CODEX_CLI_VERSION"):
            score += 70
        if stdin_json.get("codex_version") or stdin_json.get("sandbox_mode"):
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
        if isinstance(stdin_json.get("edited_paths"), list):
            paths.extend(str(p) for p in stdin_json["edited_paths"] if isinstance(p, str))

        roots = safe_cwd_from_env(env, "CODEX_PROJECT_DIR")
        cwd = first_existing_str(stdin_json, "cwd")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=first_existing_str(stdin_json, "tool_name"),
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "session_id", "thread_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("stop_hook_active", False)),
            host_version=first_existing_str(stdin_json, "codex_version") or first_existing_str(env, "CODEX_CLI_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        out: dict[str, Any] = {}
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.cloud_notice:
            out["systemMessage"] = decision.cloud_notice
        if decision.event == "pre_shell":
            if decision.decision == "deny":
                out["hookSpecificOutput"] = {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": msg or "Blocked by secfoo commit-guard.",
                }
        elif decision.event == "turn_end" and decision.decision == "followup":
            out["decision"] = "block"
            out["reason"] = msg or "secfoo turn-review found issues to fix."
        elif decision.event in {"post_edit", "session_start", "file_save"}:
            ctx = decision.additional_context or decision.agent_message
            if ctx:
                out["hookSpecificOutput"] = {
                    "hookEventName": "SessionStart" if decision.event == "session_start" else "PostToolUse",
                    "additionalContext": ctx,
                }
        if not out:
            return "", 0
        return json.dumps(out), 0
