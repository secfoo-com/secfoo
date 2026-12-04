"""GitHub Copilot (CLI, VS Code Agent Mode, and Cloud Agent) host adapter (#245)."""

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
    "preToolUse": "pre_shell",
    "PreToolUse": "pre_shell",
    "postToolUse": "post_edit",
    "PostToolUse": "post_edit",
    "agentStop": "turn_end",
    "subagentStop": "turn_end",
    "Stop": "turn_end",
    "sessionStart": "session_start",
    "SessionStart": "session_start",
    "sessionEnd": "session_end",
    "SessionEnd": "session_end",
}


class CopilotHostAdapter(HostHookAdapter):
    host_id = "copilot"
    display_name = "GitHub Copilot"
    default_timeout_seconds = 60  # explicit override above Copilot's 30s default fail-open
    supports_async = False
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.copilot/hooks/secfoo.json",
        "project": ".github/hooks/secfoo.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("COPILOT_HOME") or env.get("GITHUB_COPILOT") or "copilot" in (env.get("TERM_PROGRAM") or "").lower():
            score += 65
        raw_ev = str(stdin_json.get("hookEventName") or stdin_json.get("hook_event_name") or stdin_json.get("event") or "")
        if raw_ev in {"preToolUse", "postToolUse", "agentStop", "subagentStop"}:
            score += 35
        if "toolArgs" in stdin_json or "tool_input" in stdin_json:
            score += 10
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        raw_event = str(
            stdin_json.get("hookEventName") or stdin_json.get("hook_event_name") or stdin_json.get("event") or ""
        ).strip()
        norm_event = _EVENT_MAP.get(raw_event, raw_event.lower() or "manual")
        tool_name = first_existing_str(stdin_json, "toolName", "tool_name")

        raw_args = stdin_json.get("toolArgs") or stdin_json.get("tool_args") or stdin_json.get("tool_input")
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
                tool_args = parsed_args if isinstance(parsed_args, Mapping) else {}
            except ValueError:
                tool_args = {}
        elif isinstance(raw_args, Mapping):
            tool_args = raw_args
        else:
            tool_args = {}

        command = first_existing_str(tool_args, "command", "cmd") or first_existing_str(stdin_json, "command")
        paths: list[str] = []
        for k in ("path", "filePath", "file_path", "targetFile"):
            v = tool_args.get(k) or stdin_json.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        if isinstance(stdin_json.get("edited_paths"), list):
            paths.extend(str(p) for p in stdin_json["edited_paths"] if isinstance(p, str))

        roots = safe_cwd_from_env(env, "GITHUB_WORKSPACE", "COPILOT_WORKSPACE", "CLAUDE_PROJECT_DIR")
        cwd = first_existing_str(stdin_json, "cwd", "workspaceFolder")
        if cwd and cwd not in roots:
            roots.insert(0, cwd)

        return HookEvent(
            host=self.host_id,
            event=norm_event,
            tool_name=tool_name,
            command=command,
            edited_paths=tuple(paths),
            session_id=first_existing_str(stdin_json, "sessionId", "session_id"),
            workspace_roots=tuple(roots),
            loop_active=bool(stdin_json.get("stopHookActive") or stdin_json.get("stop_hook_active", False)),
            host_version=first_existing_str(stdin_json, "copilotVersion", "copilot_version")
            or first_existing_str(env, "COPILOT_VERSION"),
            raw_event=raw_event or None,
        )

    def render(self, decision: HookDecision) -> tuple[str, int]:
        out: dict[str, Any] = {}
        msg = decision.agent_message or decision.reason or decision.user_message
        if decision.cloud_notice:
            out["systemMessage"] = decision.cloud_notice

        if decision.event == "pre_shell":
            if decision.decision == "deny":
                out["permissionDecision"] = "deny"
                out["permissionDecisionReason"] = msg or "Blocked by secfoo commit-guard."
            else:
                out["permissionDecision"] = "allow"
        elif decision.event == "turn_end" and decision.decision == "followup":
            out["decision"] = "block"
            out["reason"] = msg or "secfoo turn-review found high-severity issues to fix."
        elif decision.event in {"post_edit", "session_start", "file_save"}:
            ctx = decision.additional_context or decision.agent_message
            if ctx:
                out["additionalContext"] = ctx

        if not out:
            return "", 0
        return json.dumps(out), 0
