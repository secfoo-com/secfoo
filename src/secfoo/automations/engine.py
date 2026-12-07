"""Execution engine for `secfoo hook <recipe> --host <tool>` (#242)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess  # nosec B404 -- fixed git / secfoo argv, no shell=True
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from secfoo import cloud
from secfoo.agents.registry import ADAPTERS
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import (
    HookDecision,
    HookEvent,
    sanitize_hook_paths,
    sanitize_workspace_roots,
)
from secfoo.automations.recipes import AutomationRecipe, load_recipe
from secfoo.config import STORE_DIR, ensure_store_dirs, write_private_text
from secfoo.mcp import effective_servers
from secfoo.runner import RunOutcome, execute_runs
from secfoo.settings import ConfigError, load_config
from secfoo.storage.repository import RunRepository
from secfoo.targets.diff import normalize_scope_path

logger = logging.getLogger(__name__)

MAX_FOLLOWUPS_PER_SESSION = 2
DEDUPE_WINDOW_SECONDS = 10.0

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class HookOutcome:
    stdout: str
    exit_code: int
    decision: str  # allow | deny | followup | context | none
    status: str  # success | skipped | failed | pending | timeout | not_submitted
    run_uuids: tuple[str, ...] = ()
    host: str = ""
    cloud_state: str = "local_only"
    reason: str = ""


def _locks_dir() -> Path:
    d = STORE_DIR / "locks"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _is_recursion_guarded(env: Mapping[str, str]) -> bool:
    raw = str(env.get("SECFOO_AUTOMATION_DEPTH") or "").strip().lower()
    return bool(raw and raw not in {"0", "false", "no"})


def _git_changed_staged(root: Path) -> list[str]:
    try:
        res = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if res.returncode == 0:
            return [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git staged diff check skipped: %s", exc)
    return []


def _git_working_changes(root: Path) -> list[str]:
    files: list[str] = []
    try:
        res = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if len(line) > 3:
                    path_part = line[3:].strip().split(" -> ")[-1].strip('"')
                    if path_part:
                        files.append(path_part)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git status check skipped: %s", exc)
    return files


def _git_diff_hash(root: Path, paths: list[str] | None, *, staged: bool = False) -> str:
    h = hashlib.sha256()
    if paths:
        for p in sorted(paths):
            h.update(p.encode("utf-8", errors="replace"))
            h.update(b"\x00")
            candidate = root / p
            if candidate.is_file():
                with contextlib.suppress(OSError):
                    h.update(candidate.read_bytes()[:65536])
    else:
        try:
            args = ["git", "-C", str(root), "diff"]
            if staged:
                args.append("--cached")
            res = subprocess.run(args, capture_output=True, timeout=5, check=False)  # nosec B603 B607
            if res.returncode == 0:
                h.update(res.stdout[:131072])
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("git diff hash skipped: %s", exc)
    return h.hexdigest()[:16]


def _match_globs(rel_paths: list[str], globs: tuple[str, ...]) -> list[str]:
    matched: list[str] = []
    for path in rel_paths:
        norm = normalize_scope_path(path)
        if not norm:
            continue
        for pat in globs:
            clean_pat = pat.strip().lstrip("./")
            if fnmatch(norm, clean_pat) or fnmatch("/" + norm, "/" + clean_pat):
                matched.append(norm)
                break
            # Handle `**/dir/**` shorthand when path starts at repo root
            if clean_pat.startswith("**/") and fnmatch(norm, clean_pat[3:]):
                matched.append(norm)
                break
    return matched


def _scope_files_for_event(recipe: AutomationRecipe, event: HookEvent, root: Path) -> list[str] | None:
    if recipe.scope == "repo":
        return None
    if recipe.scope == "staged":
        return sanitize_hook_paths(_git_changed_staged(root), (root,))
    if recipe.scope == "turn_changes":
        combined = list(event.edited_paths) + _git_working_changes(root)
        return sanitize_hook_paths(combined, (root,))
    if recipe.scope.startswith("paths:"):
        clean = sanitize_hook_paths(event.edited_paths, (root,))
        return _match_globs(clean, recipe.path_globs)
    return None


def _state_file(session_ref: str | None) -> Path:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", session_ref or "anon")[:32] or "anon"
    return _locks_dir() / f"session-{safe_id}.json"


def _load_session_state(session_ref: str | None) -> dict[str, Any]:
    path = _state_file(session_ref)
    if not path.is_file():
        return {"recent": {}, "followups": {}, "bg_notes": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("recent", {})
            data.setdefault("followups", {})
            data.setdefault("bg_notes", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("could not read session state %s: %s", path, exc)
    return {"recent": {}, "followups": {}, "bg_notes": []}


def _save_session_state(session_ref: str | None, data: dict[str, Any]) -> None:
    with contextlib.suppress(OSError):
        write_private_text(_state_file(session_ref), json.dumps(data, indent=2) + "\n")


def _meets_threshold(outcome: RunOutcome, fail_on: str) -> bool:
    min_level = _SEVERITY_ORDER.get(fail_on, 3)
    counts = {
        4: outcome.critical_count,
        3: outcome.high_count,
        2: outcome.medium_count,
        1: outcome.low_count,
    }
    return any(cnt > 0 and lvl >= min_level for lvl, cnt in counts.items())


def _format_findings_summary(outcomes: list[RunOutcome], fail_on: str) -> str:
    lines: list[str] = []
    min_level = _SEVERITY_ORDER.get(fail_on, 3)
    for out in outcomes:
        if _meets_threshold(out, fail_on):
            lines.append(
                f"{out.skill_id}: {out.critical_count} critical, {out.high_count} high, "
                f"{out.medium_count} medium, {out.low_count} low (run {out.run_uuid[:8]})"
            )
        for item in out.findings:
            sev = str(item.get("severity") or "").lower()
            if _SEVERITY_ORDER.get(sev, 0) < min_level:
                continue
            loc = item.get("file") or item.get("location") or ""
            line = item.get("line") or ""
            loc_str = f"{loc}:{line}" if loc and line else loc
            title = item.get("title") or item.get("id") or "finding"
            lines.append(f"- [{sev.upper()}] {title}" + (f" ({loc_str})" if loc_str else ""))
            if len(lines) >= 12:
                break
    return "\n".join(lines)


def _host_has_mcp_configured(host: str, root: Path, env: Mapping[str, str]) -> bool:
    if env.get("SECFOO_FORCE_HOST_MODE") == "1":
        return True
    if env.get("SECFOO_FORCE_HOST_MODE") == "0":
        return False
    # Check project .mcp.json / global cursor mcp / secfoo configured mcp_servers
    if (root / ".mcp.json").is_file() or (root / ".cursor" / "mcp.json").is_file():
        return True
    cursor_mcp = Path.home() / ".cursor" / "mcp.json"
    if cursor_mcp.is_file():
        with contextlib.suppress(OSError, ValueError):
            doc = json.loads(cursor_mcp.read_text(encoding="utf-8"))
            if isinstance(doc.get("mcpServers"), dict) and "secfoo" in doc["mcpServers"]:
                return True
    try:
        for srv in effective_servers(load_config().mcp_servers):
            if srv.name == "secfoo":
                return True
    except (OSError, ConfigError) as exc:
        logger.debug("MCP config check skipped: %s", exc)
    return False


def _default_agent_for_hook() -> str:
    try:
        cfg = load_config()
        if cfg.defaults.agent and cfg.defaults.agent in ADAPTERS:
            return cfg.defaults.agent
    except ConfigError as exc:
        logger.debug("defaults.agent lookup skipped: %s", exc)
    return "claude"


def _cloud_notice_for_state(state: str, error: str | None) -> str:
    if state == "queued":
        reason = f" ({error})" if error else ""
        return f"secfoo: report queued offline{reason}; run `secfoo cloud sync` later."
    if state == "refused":
        return "secfoo: portal upload refused (view key cannot upload; report kept local)."
    return ""


def _hash_session_ref(session_id: str | None) -> str | None:
    cleaned = cloud.sanitize_trigger({}, raw_session_id=session_id)
    val = cleaned.get("session_ref") if cleaned else None
    return str(val) if isinstance(val, str) and val else None


def _flush_outbox_status(
    repo: RunRepository,
    *,
    time_budget_seconds: float,
    limit: int,
    run_uuids: tuple[str, ...] = (),
) -> tuple[str, str | None]:
    cfg, status_info = cloud.resolve_cloud_status()
    if cfg is None:
        if status_info.get("key_kind") == "view":
            return "refused", None
        return "local_only", None
    _synced, failed = cloud.flush_outbox(repo, time_budget_seconds=time_budget_seconds, limit=limit)
    for ru in run_uuids:
        rec = repo.get_run(ru)
        if rec is not None and rec.cloud_synced_at is None and rec.sync_attempts > 0:
            return "queued", rec.last_sync_error
    if failed > 0:
        queued = repo.list_unsynced_runs(limit=1, include_outcomes=True)
        return "queued", (queued[0].last_sync_error if queued else None)
    return "synced", None


def _record_skipped_run(
    *,
    root: Path,
    recipe: AutomationRecipe,
    agent_id: str,
    trigger: dict[str, Any],
) -> tuple[str, str, str | None]:
    ensure_store_dirs()
    with RunRepository() as repo:
        pid = repo.upsert_project(str(root), root.name or str(root), "local")
        ru = repo.create_run(
            project_id=pid,
            skill_id=recipe.skills[0] if recipe.skills else recipe.id,
            skill_name=recipe.id,
            agent_id=agent_id,
            confluence_urls=[],
            trigger=trigger,
        )
        repo.complete_run(
            ru,
            status="skipped",
            exit_code=0,
            duration_seconds=0.0,
            report_path=None,
            prompt_path=None,
            stderr_excerpt="No files in scope.",
            cost_usd=0.0,
        )
        state, err = _flush_outbox_status(repo, time_budget_seconds=0.8, limit=3, run_uuids=(ru,))
        return ru, state, err


def _build_session_brief(root: Path, session_ref: str | None) -> str:
    lines: list[str] = []
    state = _load_session_state(session_ref)
    for note in state.get("bg_notes", []):
        if isinstance(note, str) and note.strip():
            lines.append(note.strip())
    if state.get("bg_notes"):
        state["bg_notes"] = []
        _save_session_state(session_ref, state)

    try:
        with RunRepository() as repo:
            pid = repo.find_project_id(str(root))
            if pid is not None:
                high_sast = [f for f in repo.list_sast_findings(project_id=pid, status="open") if f.severity in {"critical", "high"}]
                high_sca = [f for f in repo.list_sca_findings(project_id=pid, status="open") if f.severity in {"critical", "high"}]
                high_sec = [f for f in repo.list_secret_findings(project_id=pid, status="open") if f.severity in {"critical", "high"}]
                total = len(high_sast) + len(high_sca) + len(high_sec)
                if total > 0:
                    lines.append(f"secfoo open High+ findings for {root.name}: {len(high_sast)} SAST, {len(high_sca)} SCA, {len(high_sec)} secrets.")
                    for f in (high_sec + high_sast + high_sca)[:5]:
                        loc = getattr(f, "location_file", None) or getattr(f, "package", "")
                        lines.append(f"- [{f.severity.upper()}] {getattr(f, 'title', getattr(f, 'issue', 'finding'))} ({loc})")
    except (OSError, sqlite3.Error) as exc:
        logger.debug("session-brief skipped DB lookup: %s", exc)
    return "\n".join(lines)


def _spawn_detached_flush() -> None:
    secfoo_bin = shutil.which("secfoo")
    cmd = [secfoo_bin, "cloud", "sync"] if secfoo_bin else [sys.executable, "-m", "secfoo.cli", "cloud", "sync"]
    env = {**os.environ, "SECFOO_AUTOMATION_DEPTH": "1"}
    with contextlib.suppress(OSError):
        subprocess.Popen(  # nosec B603 -- fixed argv, no shell
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            **_detached_popen_kwargs(),
        )


def _detached_popen_kwargs() -> dict[str, Any]:
    """Return cross-platform kwargs that detach background child processes from parent exit."""
    if sys.platform == "win32":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
        )
        return {"creationflags": flags, "close_fds": True}
    return {"start_new_session": True, "close_fds": True}


def _resume_file(run_id: str) -> Path:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", run_id)[:64] or "job"
    return _locks_dir() / f"resume-{safe_id}.json"


def _create_resume_job(
    *,
    recipe: AutomationRecipe,
    host: str,
    root: Path,
    agent_id: str,
    scoped_files: list[str] | None,
    session_ref: str | None,
    trigger: dict[str, Any],
    timed_out: bool = False,
) -> str:
    resume_id = f"hook-{uuid.uuid4().hex[:16]}"
    job = {
        "run_id": resume_id,
        "recipe_id": recipe.id,
        "host": host,
        "root": str(root),
        "agent_id": agent_id,
        "skills": list(recipe.skills),
        "scoped_files": scoped_files,
        "fail_on": recipe.fail_on,
        "session_ref": session_ref,
        "trigger": trigger,
        "timed_out": timed_out,
    }
    write_private_text(_resume_file(resume_id), json.dumps(job, indent=2) + "\n")
    return resume_id


def _spawn_detached_resume(recipe_id: str, host: str, resume_id: str) -> bool:
    secfoo_bin = shutil.which("secfoo")
    base = [secfoo_bin] if secfoo_bin else [sys.executable, "-m", "secfoo.cli"]
    cmd = [*base, "hook", recipe_id, "--host", host, "--resume", resume_id]
    env = {**os.environ, "SECFOO_AUTOMATION_DEPTH": "1"}
    try:
        subprocess.Popen(  # nosec B603 -- fixed argv, no shell
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            **_detached_popen_kwargs(),
        )
        return True
    except OSError as exc:
        logger.debug("could not spawn detached hook resume %s: %s", resume_id, exc)
        return False


def _persist_background_outcomes(
    *,
    recipe: AutomationRecipe,
    outcomes: list[RunOutcome],
    trigger: dict[str, Any],
    session_ref: str | None,
    decision_label: str,
) -> str:
    with RunRepository() as repo:
        for o in outcomes:
            trig_final = dict(trigger)
            trig_final["decision"] = decision_label
            repo.update_run_trigger(o.run_uuid, trig_final)
        cloud_state, _err = _flush_outbox_status(
            repo,
            time_budget_seconds=1.5,
            limit=5,
            run_uuids=tuple(o.run_uuid for o in outcomes),
        )

    summary = _format_findings_summary(outcomes, recipe.fail_on)
    if summary:
        st = _load_session_state(session_ref)
        st["bg_notes"].append(f"[secfoo {recipe.id}]\n{summary}")
        _save_session_state(session_ref, st)
    return cloud_state


def resume_hook(
    *,
    resume_id: str,
    runner_fn: Callable[..., list[RunOutcome]] | None = None,
) -> HookOutcome:
    """Execute a previously backgrounded or timed-out hook job in a detached process (#242)."""
    effective_runner = runner_fn or execute_runs
    job_path = _resume_file(resume_id)
    if not job_path.is_file():
        return HookOutcome(stdout="", exit_code=0, decision="allow", status="failed", reason="resume_job_missing")

    host = ""
    try:
        job = json.loads(job_path.read_text(encoding="utf-8"))
        if not isinstance(job, dict):
            return HookOutcome(stdout="", exit_code=0, decision="allow", status="failed", reason="invalid_resume_job")
        recipe = load_recipe(str(job["recipe_id"]))
        host = str(job.get("host") or "")
        root = Path(str(job["root"]))
        agent_id = str(job.get("agent_id") or _default_agent_for_hook())
        skills = [str(s) for s in job.get("skills") or recipe.skills]
        scoped_files = job.get("scoped_files")
        session_ref = job.get("session_ref")
        trigger = dict(job.get("trigger") or {})
        timed_out = bool(job.get("timed_out"))

        outcomes = effective_runner(
            skill_ids=skills,
            target=str(root),
            confluence_urls=[],
            agent_id=agent_id,
            depth="quick",
            timeout=None,
            changed_files=scoped_files,
            trigger=trigger,
        )
        decision_label = "timeout_background" if timed_out else "background"
        cloud_state = _persist_background_outcomes(
            recipe=recipe,
            outcomes=outcomes,
            trigger=trigger,
            session_ref=session_ref,
            decision_label=decision_label,
        )
        return HookOutcome(
            stdout="",
            exit_code=0,
            decision="allow",
            status=outcomes[-1].status if outcomes else "success",
            run_uuids=tuple(o.run_uuid for o in outcomes),
            host=host,
            cloud_state=cloud_state,
        )
    except Exception as exc:
        logger.debug("secfoo hook --resume %s failed open: %s", resume_id, exc, exc_info=True)
        return HookOutcome(
            stdout="",
            exit_code=0,
            decision="allow",
            status="failed",
            host=host,
            reason=cloud.redact_key_text(str(exc)),
        )
    finally:
        with contextlib.suppress(OSError):
            job_path.unlink(missing_ok=True)


def run_hook(
    *,
    recipe_id: str,
    host: str,
    stdin_text: str,
    env: Mapping[str, str] | None = None,
    mode_override: str | None = None,
    cwd: Path | None = None,
    runner_fn: Callable[..., list[RunOutcome]] | None = None,
) -> HookOutcome:
    """Execute one hook invocation synchronously within the recipe's safety contract (#242)."""
    allow_detach = runner_fn is None
    effective_runner = runner_fn or execute_runs
    effective_env = env if env is not None else os.environ
    if _is_recursion_guarded(effective_env):
        return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=host, reason="recursion_guard")

    adapter = get_host_adapter(host)
    real_host = host
    raw_event = "manual"
    try:
        payload_obj: dict[str, Any] = json.loads(stdin_text) if stdin_text.strip() else {}
        if not isinstance(payload_obj, dict):
            payload_obj = {}
    except ValueError:
        payload_obj = {}

    try:
        real_host = detect_host(host, payload_obj, effective_env)
        adapter = get_host_adapter(real_host)
        event = adapter.parse(payload_obj, effective_env)
        raw_event = event.event
        recipe = load_recipe(recipe_id)
        roots = sanitize_workspace_roots(event.workspace_roots, fallback_cwd=cwd)
        primary_root = roots[0]
        session_ref = _hash_session_ref(event.session_id)

        # 1. Command filter for pre_shell recipes (`commit-guard`)
        if recipe.shell_match and event.event == "pre_shell":
            cmd_str = (event.command or "").strip()
            if not cmd_str or not re.search(recipe.shell_match, cmd_str):
                return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=real_host, reason="command_not_matched")

        # 2. Session-brief: fast local context read
        if recipe.id == "session-brief":
            brief = _build_session_brief(primary_root, session_ref)
            if not brief:
                return HookOutcome(stdout="", exit_code=0, decision="allow", status="success", host=real_host)
            out_txt, code = adapter.render(HookDecision(event=event.event, decision="context", additional_context=brief))
            return HookOutcome(stdout=out_txt, exit_code=code, decision="context", status="success", host=real_host)

        # 3. Session-flush: mark stale host runs not_submitted + flush outbox <= 1.5s
        if recipe.id == "session-flush":
            if session_ref:
                with RunRepository() as repo:
                    marked = repo.mark_stale_host_runs_not_submitted(session_ref)
                    c_state, c_err = _flush_outbox_status(repo, time_budget_seconds=1.0, limit=5)
                notice = _cloud_notice_for_state(c_state, c_err)
                return HookOutcome(
                    stdout="", exit_code=0, decision="allow", status="not_submitted" if marked else "success",
                    run_uuids=tuple(marked), host=real_host, cloud_state=c_state, reason=notice,
                )
            _spawn_detached_flush()
            return HookOutcome(stdout="", exit_code=0, decision="allow", status="success", host=real_host)

        # 4. Turn-review checks completed status (when provided) & loop guard
        if recipe.id == "turn-review":
            if event.turn_status and event.turn_status not in {"completed", "success", "done"}:
                return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=real_host)
            if event.loop_active or event.loop_count >= 5:
                return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=real_host, reason="host_loop_guard")

        # 5. Resolve changed/scoped files + compute diff hash
        scoped_files = _scope_files_for_event(recipe, event, primary_root)
        if scoped_files is not None and len(scoped_files) == 0:
            trigger_skip = cloud.sanitize_trigger({
                "source": "hook", "host": real_host, "host_version": event.host_version,
                "recipe": recipe.id, "recipe_version": recipe.version, "event": event.event,
                "mode": mode_override or recipe.default_mode, "decision": "none", "session_ref": session_ref,
            })
            ru, c_state, _ = _record_skipped_run(
                root=primary_root, recipe=recipe, agent_id=_default_agent_for_hook(), trigger=trigger_skip,
            )
            return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", run_uuids=(ru,), host=real_host, cloud_state=c_state)

        diff_hash = _git_diff_hash(primary_root, scoped_files, staged=(recipe.scope == "staged"))
        sess_state = _load_session_state(session_ref)

        # 6. Deduplication across shared host configs + loop guard on identical diff / >2 followups
        now_ts = time.time()
        dedupe_key = f"{recipe.id}:{diff_hash}"
        last_seen = sess_state["recent"].get(dedupe_key)
        if isinstance(last_seen, (int, float)) and (now_ts - last_seen) < DEDUPE_WINDOW_SECONDS:
            return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=real_host, reason="deduplicated")
        followup_meta = sess_state["followups"].get(recipe.id) or {"count": 0, "hashes": []}
        if recipe.id == "turn-review" and (
            followup_meta.get("count", 0) >= MAX_FOLLOWUPS_PER_SESSION
            or diff_hash in followup_meta.get("hashes", [])
        ):
            return HookOutcome(stdout="", exit_code=0, decision="allow", status="skipped", host=real_host, reason="secfoo_loop_guard")
        sess_state["recent"][dedupe_key] = now_ts
        _save_session_state(session_ref, sess_state)

        # 7. Host mode vs Delegate mode
        chosen_mode = (mode_override or recipe.default_mode).lower()
        if chosen_mode == "host" and _host_has_mcp_configured(real_host, primary_root, effective_env):
                trigger_host = cloud.sanitize_trigger({
                    "source": "hook", "host": real_host, "host_version": event.host_version,
                    "recipe": recipe.id, "recipe_version": recipe.version, "event": event.event,
                    "mode": "host", "decision": "followup", "session_ref": session_ref,
                })
                with RunRepository() as repo:
                    pid = repo.upsert_project(str(primary_root), primary_root.name or str(primary_root), "local")
                    ru = repo.create_run(
                        project_id=pid,
                        skill_id=recipe.skills[0] if recipe.skills else recipe.id,
                        skill_name=recipe.id,
                        agent_id=real_host,
                        confluence_urls=[],
                        trigger=trigger_host,
                        status="pending",
                    )
                files_hint = ", ".join(scoped_files[:8]) if scoped_files else "the repository"
                instruction = (
                    f"secfoo ({recipe.id}, run_id={ru}): run skills {', '.join(recipe.skills)} "
                    f"on {files_hint} and submit your report via MCP `submit_report(..., run_id=\"{ru}\")`."
                )
                decision_kind = "deny" if (recipe.blocking and event.event == "pre_shell") else "followup" if recipe.blocking else "context"
                out_txt, code = adapter.render(HookDecision(
                    event=event.event, decision=decision_kind, reason=instruction,
                    user_message=f"secfoo ({recipe.id}): delegating check to host agent via MCP.",
                    agent_message=instruction, additional_context=instruction,
                ))
                return HookOutcome(stdout=out_txt, exit_code=code, decision=decision_kind, status="pending", run_uuids=(ru,), host=real_host)

        agent_id = _default_agent_for_hook()
        trigger_delegate = cloud.sanitize_trigger({
            "source": "hook", "host": real_host, "host_version": event.host_version,
            "recipe": recipe.id, "recipe_version": recipe.version, "event": event.event,
            "mode": "delegate", "decision": "none", "session_ref": session_ref,
        })

        def _invoke(*, timeout_override: int | None = recipe.budget_seconds) -> list[RunOutcome]:
            return effective_runner(
                skill_ids=list(recipe.skills),
                target=str(primary_root),
                confluence_urls=[],
                agent_id=agent_id,
                depth="quick",
                timeout=timeout_override,
                changed_files=scoped_files,
                trigger=trigger_delegate,
            )

        # Non-blocking background recipes detach into `secfoo hook --resume <run>` so
        # exiting `secfoo hook` never kills an in-flight daemon thread.
        if not recipe.blocking and effective_env.get("SECFOO_HOOK_SYNC") != "1":
            if allow_detach:
                resume_id = _create_resume_job(
                    recipe=recipe,
                    host=real_host,
                    root=primary_root,
                    agent_id=agent_id,
                    scoped_files=scoped_files,
                    session_ref=session_ref,
                    trigger=trigger_delegate,
                    timed_out=False,
                )
                if _spawn_detached_resume(recipe.id, real_host, resume_id):
                    return HookOutcome(
                        stdout="",
                        exit_code=0,
                        decision="allow",
                        status="pending",
                        run_uuids=(resume_id,),
                        host=real_host,
                    )
                with contextlib.suppress(OSError):
                    _resume_file(resume_id).unlink(missing_ok=True)
            else:
                def _bg_worker() -> None:
                    try:
                        outcomes_bg = _invoke(timeout_override=None)
                        _persist_background_outcomes(
                            recipe=recipe,
                            outcomes=outcomes_bg,
                            trigger=trigger_delegate,
                            session_ref=session_ref,
                            decision_label="background",
                        )
                    except Exception as exc:  # noqa: BLE001 -- background worker must never crash process
                        logger.debug("background hook %s failed: %s", recipe.id, exc)

                t = threading.Thread(target=_bg_worker, daemon=True)
                t.start()
                return HookOutcome(stdout="", exit_code=0, decision="allow", status="pending", host=real_host)

        # Run inside a daemon thread + Event.wait rather than ThreadPoolExecutor so
        # timing out returns immediately without shutdown(wait=True) or atexit join().
        done_event = threading.Event()
        result_box: list[list[RunOutcome]] = []
        error_box: list[Exception] = []

        def _sync_worker() -> None:
            try:
                result_box.append(_invoke())
            except Exception as exc:  # noqa: BLE001 -- propagated via error_box if finished within budget
                error_box.append(exc)
            finally:
                done_event.set()

        worker = threading.Thread(target=_sync_worker, daemon=True)
        worker.start()
        if not done_event.wait(timeout=float(recipe.budget_seconds)):
            resumed_uuids: tuple[str, ...] = ()
            if allow_detach:
                resume_id = _create_resume_job(
                    recipe=recipe,
                    host=real_host,
                    root=primary_root,
                    agent_id=agent_id,
                    scoped_files=scoped_files,
                    session_ref=session_ref,
                    trigger=trigger_delegate,
                    timed_out=True,
                )
                if _spawn_detached_resume(recipe.id, real_host, resume_id):
                    resumed_uuids = (resume_id,)
                else:
                    with contextlib.suppress(OSError):
                        _resume_file(resume_id).unlink(missing_ok=True)
            out_txt, code = adapter.render(HookDecision(
                event=event.event,
                decision="allow",
                user_message=f"secfoo ({recipe.id}): timed out at {recipe.budget_seconds}s; allowing action (continuing in background).",
            ))
            return HookOutcome(
                stdout=out_txt,
                exit_code=code,
                decision="allow",
                status="timeout",
                run_uuids=resumed_uuids,
                host=real_host,
                reason="budget_exceeded",
            )
        if error_box:
            raise error_box[0]
        outcomes = result_box[0]

        # Update decision + flush outbox cleanly
        blocked = recipe.blocking and any(_meets_threshold(o, recipe.fail_on) for o in outcomes)
        dec_value = "blocked" if (blocked and event.event == "pre_shell") else "followup" if blocked else "allowed"

        with RunRepository() as repo:
            for o in outcomes:
                trig_final = dict(trigger_delegate)
                trig_final["decision"] = dec_value
                repo.update_run_trigger(o.run_uuid, trig_final)
            cloud_state, cloud_err = _flush_outbox_status(
                repo,
                time_budget_seconds=0.8,
                limit=3,
                run_uuids=tuple(o.run_uuid for o in outcomes),
            )

        notice = _cloud_notice_for_state(cloud_state, cloud_err)
        if blocked:
            summary_txt = _format_findings_summary(outcomes, recipe.fail_on)
            hook_dec = "deny" if event.event == "pre_shell" else "followup"
            if hook_dec == "followup":
                followup_meta["count"] = int(followup_meta.get("count", 0)) + 1
                followup_meta.setdefault("hashes", []).append(diff_hash)
                sess_state["followups"][recipe.id] = followup_meta
                _save_session_state(session_ref, sess_state)
            out_txt, code = adapter.render(HookDecision(
                event=event.event,
                decision=hook_dec,
                reason=f"secfoo {recipe.id} found issues >= {recipe.fail_on}:\n{summary_txt}",
                user_message=f"secfoo {recipe.id} blocked at {recipe.fail_on} severity.",
                agent_message=f"[secfoo {recipe.id}]\n{summary_txt}",
                cloud_notice=notice,
            ))
            return HookOutcome(
                stdout=out_txt, exit_code=code, decision=hook_dec,
                status=outcomes[-1].status if outcomes else "success",
                run_uuids=tuple(o.run_uuid for o in outcomes),
                host=real_host, cloud_state=cloud_state,
            )

        out_txt, code = adapter.render(HookDecision(event=event.event, decision="allow", cloud_notice=notice))
        return HookOutcome(
            stdout=out_txt, exit_code=code, decision="allow",
            status=outcomes[-1].status if outcomes else "success",
            run_uuids=tuple(o.run_uuid for o in outcomes),
            host=real_host, cloud_state=cloud_state,
        )
    except Exception as exc:
        logger.debug("secfoo hook failed open for %s (%s): %s", recipe_id, real_host, exc, exc_info=True)
        err_msg = cloud.redact_key_text(str(exc))
        out_txt, code = adapter.render(HookDecision(
            event=raw_event,
            decision="allow",
            user_message=f"secfoo ({recipe_id}): hook failed open ({err_msg[:120]}).",
        ))
        return HookOutcome(stdout=out_txt, exit_code=0 if code != 0 else code, decision="allow", status="failed", host=real_host, reason=err_msg)
