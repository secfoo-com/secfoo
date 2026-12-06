"""Execution engine for `secfoo hook` (#242)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import logging
import os
import subprocess  # nosec B404 -- fixed git/secfoo argv, no shell
import sys
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookEvent, HookResult, detect_host
from secfoo.automations.recipes import Recipe, get_recipe

DEDUP_TTL_SECONDS = 30.0
DEFAULT_DEDUP_DIR = Path.home() / ".secfoo" / "hook-dedup"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DelegateOutcome:
    """Result returned by a delegated security scan."""

    passed: bool
    findings_count: int = 0
    summary: str = ""


def _staged_files(cwd: str) -> list[str]:
    try:
        proc = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "diff", "--cached", "--name-only"],
            cwd=cwd or None,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    except (OSError, subprocess.TimeoutExpired) as exc:
        # Fail-open: git may be missing or cwd not a git repo.
        logger.debug("git diff --cached skipped: %s", exc)
    return []


def _claim_dedup_lock(
    dedup_dir: Path,
    *,
    recipe_id: str,
    session_ref: str,
    diff_hash: str,
    ttl_seconds: float = DEDUP_TTL_SECONDS,
) -> bool:
    """Return True if this invocation owns the dedup slot, False if duplicate."""
    dedup_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(f"{recipe_id}\0{session_ref}\0{diff_hash}".encode()).hexdigest()[:24]
    lock_file = dedup_dir / f"{digest}.lock"
    now = time.time()
    if lock_file.exists():
        try:
            age = now - lock_file.stat().st_mtime
            if age < ttl_seconds:
                return False
        except OSError as exc:
            # Fail-open if another process removed the lock concurrently.
            logger.debug("dedup stat ignored: %s", exc)
    try:
        lock_file.write_text(f"{now}\n", encoding="utf-8")
    except OSError:
        return True
    return True


def _severity_trips_fail_on(outcome: Any, fail_on: str) -> tuple[bool, int]:
    """Return `(tripped, matching_findings_count)` against `recipe.fail_on`."""
    crit = int(getattr(outcome, "critical_count", 0) or 0)
    high = int(getattr(outcome, "high_count", 0) or 0)
    med = int(getattr(outcome, "medium_count", 0) or 0)
    low = int(getattr(outcome, "low_count", 0) or 0)
    level = (fail_on or "high").lower()
    if level == "critical":
        count = crit
    elif level == "medium":
        count = crit + high + med
    elif level == "low":
        count = crit + high + med + low
    else:
        count = crit + high
    return count > 0, count


def _default_delegate_runner(recipe: Recipe, event: HookEvent, changed_files: list[str]) -> DelegateOutcome:
    """Run the recipe's skills via `secfoo.runner.execute_runs` with `SECFOO_HOOK_ACTIVE=1`."""
    if not changed_files and recipe.scope in ("staged", "turn_changes"):
        return DelegateOutcome(passed=True, findings_count=0, summary="No changed files to scan.")

    from secfoo import runner as secfoo_runner

    cwd = event.workspace_roots[0] if event.workspace_roots else "."
    prev_hook_flag = os.environ.get("SECFOO_HOOK_ACTIVE")
    os.environ["SECFOO_HOOK_ACTIVE"] = "1"
    try:
        outcomes = secfoo_runner.execute_runs(
            skill_ids=list(recipe.skills),
            target=cwd,
            confluence_urls=[],
            agent_id="api",
            depth="quick",
            timeout=max(10, int(recipe.budget_seconds)),
            changed_files=changed_files,
        )
    finally:
        if prev_hook_flag is None:
            os.environ.pop("SECFOO_HOOK_ACTIVE", None)
        else:
            os.environ["SECFOO_HOOK_ACTIVE"] = prev_hook_flag

    total_findings = 0
    tripped = False
    for out in outcomes:
        hit, count = _severity_trips_fail_on(out, recipe.fail_on)
        total_findings += count
        if hit:
            tripped = True

    if tripped:
        return DelegateOutcome(
            passed=False,
            findings_count=total_findings,
            summary=f"Found {total_findings} {recipe.fail_on}+ issue(s) across {', '.join(recipe.skills)}.",
        )
    return DelegateOutcome(
        passed=True,
        findings_count=0,
        summary=f"Scanned {len(changed_files)} file(s) with {', '.join(recipe.skills)}: no {recipe.fail_on}+ issues.",
    )


def _spawn_background_scan(recipe: Recipe, cwd: str, changed_files: list[str]) -> None:
    """Launch a detached `secfoo run` subprocess so backgrounded scans outlive `secfoo hook`."""
    if not recipe.skills:
        return
    env = dict(os.environ)
    env["SECFOO_HOOK_ACTIVE"] = "1"
    argv = [
        sys.executable,
        "-m",
        "secfoo",
        "run",
        "--target",
        cwd or ".",
        "--depth",
        "quick",
        "--agent",
        "api",
        "--fail-on",
        recipe.fail_on,
    ]
    for skill in recipe.skills:
        argv.extend(["--skill", skill])
    if changed_files:
        argv.extend(["--changed-files", ",".join(changed_files)])

    popen_kwargs: dict[str, Any] = {
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    try:
        subprocess.Popen(argv, **popen_kwargs)  # nosec B603 -- fixed argv, no shell
    except OSError as exc:
        logger.debug("background scan spawn failed (fail-open): %s", exc)


def execute_hook(
    recipe_id: str,
    *,
    declared_host: str | None = None,
    stdin_text: str = "",
    env: Mapping[str, str] | None = None,
    user_recipes_dir: Path | None = None,
    dedup_dir: Path = DEFAULT_DEDUP_DIR,
    mcp_configured: bool = False,
    delegate_fn: Callable[[Recipe, HookEvent, list[str]], DelegateOutcome] | None = None,
) -> tuple[str, int, str | None]:
    """Execute one hook invocation. Fail-open: never crashes the host on internal error.

    Returns `(stdout_text, exit_code, warning_message)`.
    """
    active_env = dict(os.environ if env is None else env)
    warning: str | None = None

    try:
        payload: dict[str, Any] = {}
        if stdin_text.strip():
            loaded = json.loads(stdin_text)
            if isinstance(loaded, dict):
                payload = loaded

        effective_host, mismatch_warn = detect_host(declared_host, payload, active_env)
        warning = mismatch_warn

        # 1. Recursion guard: never trigger hooks from inside a delegated secfoo run
        if active_env.get("SECFOO_HOOK_ACTIVE") == "1":
            out, code = render_for_host(effective_host, HookResult(decision="allow"))
            return out, code, warning

        recipe = get_recipe(recipe_id, user_dir=user_recipes_dir)
        if recipe is None:
            out, code = render_for_host(effective_host, HookResult(decision="allow"))
            return out, code, f"unknown automation recipe {recipe_id!r}; failing open"

        event = parse_for_host(effective_host, payload, active_env)

        # 2. Loop guard (e.g. Stop / continuation hooks)
        if event.loop_active:
            out, code = render_for_host(
                effective_host,
                HookResult(decision="continue" if event.event == "stop" else "allow", event=event.event),
            )
            return out, code, warning

        # 3. Event / shell filter
        if recipe.events and event.event not in recipe.events:
            out, code = render_for_host(effective_host, HookResult(decision="allow", event=event.event))
            return out, code, warning
        if event.event == "pre_shell" and not recipe.matches_shell(event.command):
            out, code = render_for_host(effective_host, HookResult(decision="allow", event=event.event))
            return out, code, warning

        # 4. Scope changed files & deduplicate across multiple host configs
        cwd = event.workspace_roots[0] if event.workspace_roots else "."
        changed = _staged_files(cwd) if recipe.scope == "staged" else list(event.edited_paths)
        diff_hash = hashlib.sha256("\n".join(sorted(changed) + [event.command]).encode()).hexdigest()[:16]
        if not _claim_dedup_lock(
            dedup_dir,
            recipe_id=recipe.id,
            session_ref=event.session_id or "default",
            diff_hash=diff_hash,
        ):
            out, code = render_for_host(effective_host, HookResult(decision="allow", event=event.event))
            return out, code, warning

        # 5. Mode selection: host (when MCP configured) vs delegate
        if recipe.default_mode == "host" and mcp_configured:
            run_id = uuid.uuid4().hex[:12]
            skills_str = ", ".join(recipe.skills)
            msg = (
                f"Run secfoo skills ({skills_str}) on {len(changed)} file(s) "
                f"and call submit_report (run_id={run_id})."
            )
            out, code = render_for_host(
                effective_host,
                HookResult(decision="warn", event=event.event, message=msg, run_id=run_id),
            )
            return out, code, warning

        runner = delegate_fn or _default_delegate_runner
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(runner, recipe, event, changed)
        try:
            outcome = fut.result(timeout=max(0.05, float(recipe.budget_seconds)))
        except concurrent.futures.TimeoutError:
            # Non-blocking shutdown so `secfoo hook` returns immediately; hand off to detached subprocess.
            pool.shutdown(wait=False)
            _spawn_background_scan(recipe, cwd, changed)
            msg = (
                f"secfoo recipe '{recipe.id}' exceeded {recipe.budget_seconds}s budget; "
                "continuing in background."
            )
            out, code = render_for_host(
                effective_host,
                HookResult(decision="warn", event=event.event, message=msg, backgrounded=True),
            )
            return out, code, warning
        else:
            pool.shutdown(wait=False)

        if not outcome.passed:
            decision = "deny" if recipe.blocking else "warn"
            out, code = render_for_host(
                effective_host,
                HookResult(
                    decision=decision,
                    event=event.event,
                    reason=outcome.summary or f"secfoo recipe {recipe.id!r} found {outcome.findings_count} issue(s)",
                    message=outcome.summary,
                    findings_count=outcome.findings_count,
                ),
            )
            return out, code, warning

        out, code = render_for_host(
            effective_host,
            HookResult(decision="allow", event=event.event, message=outcome.summary),
        )
        return out, code, warning
    except Exception as exc:  # noqa: BLE001 -- fail-open by contract
        print(f"[secfoo hook] fail-open error: {exc}", file=sys.stderr)
        return "", 0, str(exc)
