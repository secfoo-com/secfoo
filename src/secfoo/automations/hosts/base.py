"""Normalized hook event/result types and host auto-detection (#242)."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class HookEvent:
    """Normalized representation of a host hook invocation."""

    event: str  # pre_shell | post_edit | stop | session_end | unknown
    tool_name: str = ""
    command: str = ""
    edited_paths: tuple[str, ...] = ()
    session_id: str = ""
    workspace_roots: tuple[str, ...] = ()
    loop_active: bool = False
    host_version: str = ""


@dataclass(frozen=True)
class HookResult:
    """Normalized outcome rendered into each host's native JSON/exit contract."""

    decision: str = "allow"  # allow | deny | warn | continue
    event: str = "pre_shell"
    reason: str = ""
    message: str = ""
    backgrounded: bool = False
    run_id: str | None = None
    findings_count: int = 0
    details: dict[str, Any] = field(default_factory=dict)


def detect_host(
    declared_host: str | None,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
) -> tuple[str, str | None]:
    """Resolve the effective host adapter.

    An explicit ``declared_host`` (from ``--host``) is authoritative; auto-detection
    only applies when ``declared_host`` is omitted. If runtime env/payload signals
    differ from ``declared_host``, log at debug level without switching adapters.
    """
    detected: str | None = None
    if env.get("CURSOR_VERSION") or "loop_count" in payload or "hook_event_name" in payload and "cursor_version" in payload:
        detected = "cursor"
    elif env.get("DROID_VERSION") or "droid_version" in payload:
        detected = "droid"
    elif env.get("GEMINI_CLI") or env.get("GEMINI_PROJECT_DIR"):
        detected = "gemini"
    elif env.get("ANTIGRAVITY_AGENT") or env.get("AGY_SESSION_ID") or "continuationActive" in payload:
        detected = "antigravity"
    elif env.get("KIRO_VERSION") or env.get("KIRO_PROJECT_DIR"):
        detected = "kiro"
    elif env.get("GITHUB_COPILOT_CLI") or "hookEventName" in payload and "toolArgs" in payload:
        detected = "copilot"
    elif env.get("OPENCODE_VERSION") or env.get("OPENCODE_SESSION_ID"):
        detected = "opencode"
    elif env.get("CODEX_SANDBOX") or env.get("CODEX_CLI"):
        detected = "codex"
    elif env.get("CLAUDE_PROJECT_DIR") or "stop_hook_active" in payload or "hook_event_name" in payload:
        detected = "claude"

    if declared_host:
        if detected and declared_host != detected:
            logger.debug(
                "host signal differs from --host=%s (detected %s); keeping declared host",
                declared_host,
                detected,
            )
        return declared_host, None

    return detected or "claude", None
