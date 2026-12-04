"""Common normalized hook event, decision, and untrusted input sanitization (#242)."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from secfoo.skills.renderer import DEFAULT_EXCLUDE_PATHS

MAX_HOOK_PATHS = 200


@dataclass(frozen=True)
class HookEvent:
    host: str
    event: str  # pre_shell | post_edit | turn_end | session_start | session_end | file_save | schedule | manual
    tool_name: str | None = None
    command: str | None = None
    edited_paths: tuple[str, ...] = ()
    session_id: str | None = None
    workspace_roots: tuple[str, ...] = ()
    loop_active: bool = False
    loop_count: int = 0
    host_version: str | None = None
    raw_event: str | None = None
    turn_status: str | None = None
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HookDecision:
    event: str
    decision: str  # allow | deny | followup | context | none
    reason: str = ""
    user_message: str = ""
    agent_message: str = ""
    additional_context: str = ""
    cloud_notice: str = ""


def sanitize_workspace_roots(raw_roots: Iterable[str | Path], *, fallback_cwd: Path | None = None) -> tuple[Path, ...]:
    roots: list[Path] = []
    for item in raw_roots:
        text = str(item or "").strip()
        if not text or any(ord(ch) < 32 for ch in text):
            continue
        try:
            resolved = Path(text).expanduser().resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved not in roots:
            roots.append(resolved)
    if not roots:
        roots.append((fallback_cwd or Path.cwd()).resolve())
    return tuple(roots)


def _is_excluded(rel_posix: str, excludes: tuple[str, ...]) -> bool:
    parts = [p for p in rel_posix.split("/") if p]
    for pattern in excludes:
        clean = pattern.rstrip("/")
        if clean in parts or rel_posix.startswith(clean + "/") or rel_posix == clean:
            return True
    return False


def sanitize_hook_paths(
    raw_paths: Iterable[str],
    workspace_roots: tuple[Path, ...],
    *,
    excludes: tuple[str, ...] = tuple(DEFAULT_EXCLUDE_PATHS),
    max_paths: int = MAX_HOOK_PATHS,
) -> list[str]:
    """Filter untrusted hook file paths strictly inside workspace roots (#242 item 8)."""
    if not workspace_roots:
        return []
    primary = workspace_roots[0]
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_paths:
        text = str(raw or "").strip()
        if not text or any(ord(ch) < 32 for ch in text) or "\n" in text or "\r" in text:
            continue
        # Quick reject suspicious raw relative escapes unless resolve proves inside root
        p = Path(text)
        for root in workspace_roots:
            try:
                candidate = p if p.is_absolute() else (root / p)
                resolved = candidate.resolve(strict=False)
                if resolved.is_symlink():
                    real_target = resolved.resolve(strict=False)
                    if not any(real_target.is_relative_to(r) for r in workspace_roots):
                        continue
                if resolved.is_relative_to(root):
                    rel = resolved.relative_to(primary if resolved.is_relative_to(primary) else root).as_posix()
                    if not rel or rel == "." or rel.startswith("../") or "/../" in rel:
                        continue
                    if _is_excluded(rel, excludes):
                        continue
                    if rel not in seen:
                        seen.add(rel)
                        cleaned.append(rel)
                    break
            except (OSError, ValueError):
                continue
        if len(cleaned) >= max_paths:
            break
    return cleaned


class HostHookAdapter(ABC):
    host_id: str
    display_name: str
    config_scope_paths: ClassVar[dict[str, str]] = {}
    default_timeout_seconds: int = 60
    supports_async: bool = False
    supports_async_rewake: bool = False

    def detect_confidence(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> int:
        """Return 0-100 confidence that `stdin_json` + `env` originated from this host."""
        return 0

    @abstractmethod
    def parse(self, stdin_json: Mapping[str, Any], env: Mapping[str, str]) -> HookEvent:
        """Normalize raw host hook payload + env into `HookEvent`."""

    @abstractmethod
    def render(self, decision: HookDecision) -> tuple[str, int]:
        """Serialize `HookDecision` into `(stdout, exit_code)` in the host's native format."""


def default_hook_command(recipe_id: str, host_id: str, *, secfoo_bin: str = "secfoo") -> str:
    return f"{secfoo_bin} hook {recipe_id} --host {host_id}"


def first_existing_str(mapping: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def safe_cwd_from_env(env: Mapping[str, str], *vars_to_check: str) -> list[str]:
    roots: list[str] = []
    for name in vars_to_check:
        val = (env.get(name) or "").strip()
        if val and os.path.isdir(val):
            roots.append(val)
    return roots
