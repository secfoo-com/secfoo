"""Registry and cross-config host detection for AI tool hook adapters (#242)."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from secfoo.automations.hosts.antigravity import AntigravityHostAdapter
from secfoo.automations.hosts.base import HostHookAdapter
from secfoo.automations.hosts.claude_code import ClaudeCodeHostAdapter
from secfoo.automations.hosts.gemini_cli import GeminiCLIHostAdapter

logger = logging.getLogger(__name__)

HOSTS: dict[str, HostHookAdapter] = {
    "claude-code": ClaudeCodeHostAdapter(),
    "gemini-cli": GeminiCLIHostAdapter(),
    "antigravity": AntigravityHostAdapter(),
}


def get_host_adapter(host_id: str) -> HostHookAdapter:
    clean = (host_id or "").strip().lower()
    if clean not in HOSTS:
        known = ", ".join(sorted(HOSTS))
        raise ValueError(f"Unknown automation host {host_id!r}. Supported: {known}")
    return HOSTS[clean]


def detect_host(declared_host: str, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> str:
    """Detect real calling host from env + payload shape, warning on mismatch (#242).

    Prevents misattribution when Copilot/Devin/Grok Build invoke a shared
    `.claude/settings.json` hook passing `--host claude-code`.
    """
    # Strong explicit env overrides for known cross-config aliases
    if (
        (env.get("CURSOR_VERSION") or stdin_json.get("cursor_version"))
        and "grok-build" in HOSTS
        and declared_host != "grok-build"
    ):
        logger.warning("Declared --host %s overridden by CURSOR_VERSION -> grok-build", declared_host)
        return "grok-build"
    if (
        (env.get("COPILOT_HOME") or env.get("GITHUB_COPILOT") or "copilot" in (env.get("TERM_PROGRAM") or "").lower())
        and "copilot" in HOSTS
        and declared_host != "copilot"
    ):
        logger.warning("Declared --host %s overridden by Copilot env -> copilot", declared_host)
        return "copilot"

    best_host = declared_host
    best_score = -1
    declared_score = 0
    for hid, adapter in HOSTS.items():
        score = adapter.detect_confidence(stdin_json, env)
        if hid == declared_host:
            declared_score = score
        if score > best_score:
            best_score = score
            best_host = hid

    if best_host != declared_host and best_score >= declared_score + 20:
        logger.warning(
            "Hook declared --host %s (score=%d) appears to come from %s (score=%d)",
            declared_host, declared_score, best_host, best_score,
        )
        return best_host
    return declared_host
