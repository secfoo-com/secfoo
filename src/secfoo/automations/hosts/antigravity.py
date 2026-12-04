"""Antigravity (`agy`) host adapter (`.agents/hooks.json`, `continuationActive`, `injectSteps`) (#247)."""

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
    "PreInvocation": "session_start",
    "PostInvocation": "turn_end",
}


class AntigravityHostAdapter(HostHookAdapter):
    host_id = "antigravity"
    display_name = "Antigravity (agy)"
    default_timeout_seconds = 30
    supports_async = False
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.gemini/config/hooks.json",
        "project": ".agents/hooks.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("ANTIGRAVITY_CLI") or env.get("AGY_VERSION") or env.get("AGY_SESSION_ID"):
            score += 75
        if "continuationActive" in stdin_json or "fullyIdle" in stdin_json:
            score += 40
        if stdin_json.get("tool_name") == "run_command":
            score += 20
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = str(stdin_json.get("hook_event_name") or stdin_json.get("event") or "").strip()
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_input = stdin_json.get("tool_input") if isinstance(stdin_json.get("tool_input"), Mapping) else {}
        command = first_existing_str(tool_input, "CommandLine", "command") or first_existing_str(stdin_json, "command")
        paths: list[str] = []
        for k in ("TargetFile", "AbsolutePath", "file_path", "path"):
            v = tool_input.get(k) or stdin_json.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        roots = safe_cwd_from_env(env, "AGY_PROJECT_DIR")
        cwd = first_existing_str(stdin_json, "cwd")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=first_existing_str(stdin_json, "tool_name"),
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "session_id", "conversation_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("continuationActive", False)),
            host_version=first_existing_str(stdin_json, "agy_version") or first_existing_str(env, "AGY_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        out: dict[str, Any] = {}
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.cloud_notice:
            out["systemMessage"] = decision.cloud_notice
        if decision.event == "pre_shell":
            if decision.decision == "deny":
                out["decision"] = "deny"
                out["reason"] = msg or "Blocked by secfoo commit-guard."
            else:
                out["decision"] = "allow"
        elif decision.event == "turn_end" and decision.decision == "followup":
            out["decision"] = "continue"
            out["reason"] = msg or "secfoo turn-review found high-severity issues to fix."
        elif decision.event in {"session_start", "post_edit", "file_save"}:
            ctx = decision.additional_context or decision.agent_message
            if ctx:
                if decision.event == "session_start":
                    out["injectSteps"] = [{"title": "Review open secfoo High+ findings", "status": "pending"}]
                out["additionalContext"] = ctx
        if not out:
            return "", 0
        return json.dumps(out), 0
