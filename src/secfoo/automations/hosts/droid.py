"""Factory Droid hook host adapter (#249)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts import claude
from secfoo.automations.hosts.base import HookEvent, HookResult


def parse(stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
    """Parse Factory Droid hook payload (Claude-compatible with Droid env vars)."""
    ev = claude.parse(stdin_json, env)
    raw_event = str(stdin_json.get("hook_event_name") or "")
    norm_event = "session_start" if raw_event == "SessionStart" else ev.event

    roots = list(ev.workspace_roots)
    if env.get("FACTORY_PROJECT_DIR") and env["FACTORY_PROJECT_DIR"] not in roots:
        roots.insert(0, str(env["FACTORY_PROJECT_DIR"]))

    return HookEvent(
        event=norm_event,
        tool_name=ev.tool_name,
        command=ev.command,
        edited_paths=ev.edited_paths,
        session_id=ev.session_id,
        workspace_roots=tuple(roots),
        loop_active=ev.loop_active,
        host_version=str(env.get("DROID_VERSION") or ev.host_version),
    )


def render(result: HookResult) -> tuple[str, int]:
    """Render HookResult for Factory Droid (exit 2 blocks PreToolUse; Stop uses decision=block)."""
    if result.decision == "deny":
        reason = result.reason or result.message or "Blocked by secfoo"
        if result.event == "stop":
            return json.dumps({"decision": "block", "reason": reason}), 0
        if result.event == "pre_shell":
            return reason, 2
        return reason, 0

    if result.event in ("session_start", "post_edit") and (result.message or result.reason):
        return json.dumps({"additionalContext": result.message or result.reason}), 0

    return "", 0
