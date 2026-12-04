"""Claude Code host adapter — reference automation implementation (#242, #243)."""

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


class ClaudeCodeHostAdapter(HostHookAdapter):
    host_id = "claude-code"
    display_name = "Claude Code"
    default_timeout_seconds = 600
    supports_async = True
    supports_async_rewake = True
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.claude/settings.json",
        "project": ".claude/settings.json",
        "local": ".claude/settings.local.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("CLAUDE_PROJECT_DIR") and not env.get("CURSOR_VERSION"):
            score += 55
        if env.get("CLAUDE_CODE_ENTRYPOINT") or env.get("CLAUDE_PLUGIN_ROOT"):
            score += 30
        if stdin_json.get("hook_event_name") in _EVENT_MAP and "cursor_version" not in stdin_json:
            score += 25
        if "stop_hook_active" in stdin_json:
            score += 15
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = str(stdin_json.get("hook_event_name") or "").strip()
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_name = first_existing_str(stdin_json, "tool_name")
        tool_input = stdin_json.get("tool_input") if isinstance(stdin_json.get("tool_input"), Mapping) else {}
        command = first_existing_str(tool_input, "command")
        paths: list[str] = []
        for k in ("file_path", "path", "filePath", "target_file"):
            v = tool_input.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        if isinstance(stdin_json.get("edited_paths"), list):
            paths.extend(str(p) for p in stdin_json["edited_paths"] if isinstance(p, str))

        roots = safe_cwd_from_env(env, "CLAUDE_PROJECT_DIR")
        cwd = first_existing_str(stdin_json, "cwd")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=tool_name,
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "session_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("stop_hook_active", False)),
            host_version=first_existing_str(stdin_json, "claude_code_version")
            or first_existing_str(env, "CLAUDE_CODE_VERSION"),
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
            elif decision.additional_context or decision.user_message:
                out["hookSpecificOutput"] = {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": decision.user_message or decision.additional_context,
                }
        elif decision.event == "turn_end":
            if decision.decision == "followup":
                out["decision"] = "block"
                out["reason"] = msg or "secfoo turn-review found issues to fix."
        elif decision.event in {"session_start", "post_edit", "file_save"}:
            ctx = decision.additional_context or decision.agent_message
            if ctx:
                hook_name = "SessionStart" if decision.event == "session_start" else "PostToolUse"
                out["hookSpecificOutput"] = {
                    "hookEventName": hook_name,
                    "additionalContext": ctx,
                }

        if not out:
            return "", 0
        return json.dumps(out), 0
