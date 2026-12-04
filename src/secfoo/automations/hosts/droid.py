"""Factory Droid host adapter (Claude-compatible payloads + droid exec guard) (#249)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

from secfoo.automations.hosts.base import (
    HookEvent,
    first_existing_str,
    safe_cwd_from_env,
)
from secfoo.automations.hosts.claude_code import ClaudeCodeHostAdapter


class DroidHostAdapter(ClaudeCodeHostAdapter):
    host_id = "droid"
    display_name = "Factory Droid"
    default_timeout_seconds = 60
    supports_async = False
    supports_async_rewake = False
    config_scope_paths: ClassVar[dict[str, str]] = {
        "user": "~/.factory/hooks.json",
        "project": ".factory/hooks.json",
    }

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        score = 0
        if env.get("FACTORY_API_KEY") or env.get("DROID_SESSION_ID") or env.get("FACTORY_PROJECT_DIR"):
            score += 75
        if stdin_json.get("droid_version"):
            score += 40
        if stdin_json.get("hook_event_name") and score > 0:
            score += 15
        return min(score, 100)

    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        base_ev = super().parse(stdin_json, env)
        roots = list(base_ev.workspace_roots)
        for dr in safe_cwd_from_env(env, "FACTORY_PROJECT_DIR", "DROID_CWD"):
            if dr not in roots:
                roots.append(dr)
        return HookEvent(
            host=self.host_id,
            event=base_ev.event,
            tool_name=base_ev.tool_name,
            command=base_ev.command,
            edited_paths=base_ev.edited_paths,
            session_id=base_ev.session_id,
            workspace_roots=tuple(roots),
            loop_active=base_ev.loop_active,
            host_version=first_existing_str(stdin_json, "droid_version")
            or first_existing_str(env, "DROID_VERSION"),
            raw_event=base_ev.raw_event,
        )
