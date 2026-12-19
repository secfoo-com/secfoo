"""Execution engine for `secfoo hook` (#242)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shlex
import subprocess  # nosec B404 -- fixed git/secfoo argv, no shell
import sys
import tempfile
import threading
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

logger = logging.getLogger(__name__)


def _default_dedup_dir() -> Path:
    from secfoo import config as config_module

    return config_module.STORE_DIR / "hook-dedup"


@dataclass(frozen=True)
class DelegateOutcome:
    """Result returned by a delegated security scan."""

    passed: bool
    findings_count: int = 0
    summary: str = ""
    incomplete: bool = False


def _run_git_lines(cwd: str, args: list[str]) -> list[str] | None:
    try:
        proc = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", *args],
            cwd=cwd or None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return [name for name in proc.stdout.split("\0") if name]
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("git %s skipped: %s", " ".join(args[:2]), exc)
    return None


def _staged_files(cwd: str) -> list[str]:
    # -z: otherwise git quotes paths with non-ASCII or special
    # characters ("caf\303\251.py"), which match no file.
    return _run_git_lines(cwd, ["diff", "--cached", "--name-only", "-z"]) or []


_COMMIT_VALUE_OPTS = frozenset(
    {
        "-m",
        "--message",
        "-F",
        "--file",
        "-C",
        "--reuse-message",
        "-c",
        "--reedit-message",
        "--fixup",
        "--squash",
        "-u",
        "--untracked-files",
        "--cleanup",
        "--author",
        "--date",
        "-t",
        "--template",
        "-S",
        "--gpg-sign",
        "--pathspec-from-file",
        "--trailer",
    }
)
_GIT_GLOBAL_VALUE_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path", "--config-env"}
)


def _extract_git_subcommand(command: str) -> tuple[str | None, list[str]]:
    if not command.strip():
        return None, []
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return None, []
    # Find the `git` subcommand in the last relevant segment (handles `cd x && git ...` or `VAR=1 git ...`).
    for idx, tok in enumerate(tokens):
        if tok != "git":
            continue
        i = idx + 1
        while i < len(tokens):
            cur = tokens[i]
            if cur in _GIT_GLOBAL_VALUE_OPTS:
                i += 2
                continue
            if cur.startswith("-"):
                i += 1
                continue
            if cur in ("commit", "push"):
                return cur, tokens[i + 1 :]
            break
    return None, []


def _push_diff_files(cwd: str) -> list[str]:
    upstream = _run_git_lines(cwd, ["diff", "--name-only", "-z", "@{upstream}...HEAD"])
    if upstream is not None:
        return upstream
    try:
        sym = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
            cwd=cwd or None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        candidates = [sym.stdout.strip()] if sym.returncode == 0 and sym.stdout.strip() else []
    except (OSError, subprocess.TimeoutExpired):
        candidates = []
    for base in [*candidates, "origin/main", "origin/master"]:
        diff = _run_git_lines(cwd, ["diff", "--name-only", "-z", f"{base}...HEAD"])
        if diff is not None:
            return diff
    return []


def _files_for_staged_scope(cwd: str, command: str) -> list[str]:
    subcmd, args = _extract_git_subcommand(command)
    if subcmd == "push":
        return _push_diff_files(cwd)
    if subcmd == "commit":
        commit_all = False
        paths: list[str] = []
        i = 0
        after_double_dash = False
        while i < len(args):
            tok = args[i]
            if after_double_dash:
                paths.append(tok)
                i += 1
                continue
            if tok == "--":
                after_double_dash = True
                i += 1
                continue
            if tok in _COMMIT_VALUE_OPTS:
                i += 2
                continue
            if tok.startswith("--"):
                if tok == "--all":
                    commit_all = True
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                flags = tok[1:]
                if "a" in flags:
                    commit_all = True
                # Combined short flags like `-am "msg"` consume the next token if the last flag takes a value.
                if f"-{flags[-1]}" in _COMMIT_VALUE_OPTS:
                    i += 2
                else:
                    i += 1
                continue
            paths.append(tok)
            i += 1
        if paths:
            return paths
        if commit_all:
            return _run_git_lines(cwd, ["diff", "--name-only", "-z", "HEAD"]) or []
    return _staged_files(cwd)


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


def _resolve_hook_agent(recipe: Recipe, agent_override: str | None = None) -> str:
    """Resolve agent id: CLI --agent -> recipe.agent -> ~/.secfoo/config.toml default -> claude."""
    if agent_override:
        return agent_override
    if recipe.agent:
        return recipe.agent
    from secfoo.settings import ConfigError, load_config

    try:
        return load_config().defaults.agent or "claude"
    except ConfigError:
        return "claude"


def _evaluate_outcomes(outcomes: list[Any], recipe: Recipe, changed_files: list[str]) -> DelegateOutcome:
    """Evaluate runner/JSON outcomes, flagging non-success statuses as incomplete."""
    total_findings = 0
    tripped = False
    incomplete_statuses: list[str] = []

    for out in outcomes:
        if isinstance(out, Mapping):
            status = str(out.get("status") or "success")
            sev = out.get("severity") or {}
            norm = type(
                "_Sev",
                (),
                {
                    "critical_count": sev.get("critical", out.get("critical_count", 0)),
                    "high_count": sev.get("high", out.get("high_count", 0)),
                    "medium_count": sev.get("medium", out.get("medium_count", 0)),
                    "low_count": sev.get("low", out.get("low_count", 0)),
                },
            )()
            hit, count = _severity_trips_fail_on(norm, recipe.fail_on)
        else:
            status = str(getattr(out, "status", None) or "success")
            hit, count = _severity_trips_fail_on(out, recipe.fail_on)

        total_findings += count
        if hit:
            tripped = True
        if status != "success":
            incomplete_statuses.append(status)

    if tripped:
        return DelegateOutcome(
            passed=False,
            findings_count=total_findings,
            summary=f"Found {total_findings} {recipe.fail_on}+ issue(s) across {', '.join(recipe.skills)}.",
        )
    if incomplete_statuses:
        unique = ", ".join(dict.fromkeys(incomplete_statuses))
        return DelegateOutcome(
            passed=False,
            findings_count=0,
            summary=f"secfoo scan did not complete: {unique}",
            incomplete=True,
        )
    return DelegateOutcome(
        passed=True,
        findings_count=0,
        summary=f"Scanned {len(changed_files)} file(s) with {', '.join(recipe.skills)}: no {recipe.fail_on}+ issues.",
    )


def _default_delegate_runner(
    recipe: Recipe,
    event: HookEvent,
    changed_files: list[str],
    *,
    agent_id: str | None = None,
) -> DelegateOutcome:
    """Run the recipe's skills via `secfoo.runner.execute_runs` with `SECFOO_HOOK_ACTIVE=1`."""
    if not changed_files and recipe.scope in ("staged", "turn_changes"):
        return DelegateOutcome(passed=True, findings_count=0, summary="No changed files to scan.")

    from secfoo import runner as secfoo_runner

    resolved_agent = _resolve_hook_agent(recipe, agent_id)
    cwd = event.workspace_roots[0] if event.workspace_roots else "."
    prev_hook_flag = os.environ.get("SECFOO_HOOK_ACTIVE")
    os.environ["SECFOO_HOOK_ACTIVE"] = "1"
    try:
        outcomes = secfoo_runner.execute_runs(
            skill_ids=list(recipe.skills),
            target=cwd,
            confluence_urls=[],
            agent_id=resolved_agent,
            depth="quick",
            timeout=max(10, int(recipe.budget_seconds)),
            changed_files=changed_files,
        )
    finally:
        if prev_hook_flag is None:
            os.environ.pop("SECFOO_HOOK_ACTIVE", None)
        else:
            os.environ["SECFOO_HOOK_ACTIVE"] = prev_hook_flag

    return _evaluate_outcomes(outcomes, recipe, changed_files)


def _write_changed_files_list(changed_files: list[str], cwd: str, work_dir: Path) -> Path:
    """Write `changed_files` one per line for `secfoo run --changed-files <file>`.

    `--changed-files` takes a file of newline-separated paths, not the paths
    themselves. Hosts often report absolute paths, while findings are relative
    to the scan target, so paths under `cwd` are made relative to it.
    """
    root = Path(cwd or ".").resolve()
    lines: list[str] = []
    for raw in changed_files:
        candidate = Path(raw)
        if candidate.is_absolute():
            try:
                candidate = candidate.resolve().relative_to(root)
            except ValueError:
                pass
        lines.append(candidate.as_posix())
    list_path = work_dir / "changed-files.txt"
    list_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return list_path


def _secfoo_command() -> list[str]:
    """argv prefix that re-runs this secfoo installation.

    A PyInstaller build (npm package, standalone binary) is itself the CLI,
    and its `sys.executable` cannot take `-m`. Everywhere else, run the
    package under the current interpreter so the scan uses the same install.
    """
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "secfoo"]


def _build_detached_run_argv(
    recipe: Recipe,
    cwd: str,
    changed_files: list[str],
    agent_id: str,
    *,
    work_dir: Path,
) -> list[str]:
    argv = [
        *_secfoo_command(),
        "run",
        "--target",
        cwd or ".",
        "--depth",
        "quick",
        "--json",
        "--rescan",
        "--agent",
        agent_id,
        "--fail-on",
        recipe.fail_on,
    ]
    for skill in recipe.skills:
        argv.extend(["--skill", skill])
    if changed_files:
        argv.extend(["--changed-files", str(_write_changed_files_list(changed_files, cwd, work_dir))])
    return argv


def _spawn_detached_process(argv: list[str], *, stdout_target: Any) -> subprocess.Popen[Any] | None:
    env = dict(os.environ)
    env["SECFOO_HOOK_ACTIVE"] = "1"
    popen_kwargs: dict[str, Any] = {
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": stdout_target,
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
        return subprocess.Popen(argv, **popen_kwargs)  # nosec B603 -- fixed argv, no shell
    except OSError as exc:
        logger.debug("background scan spawn failed (fail-open): %s", exc)
        return None


def _spawn_background_scan(
    recipe: Recipe,
    cwd: str,
    changed_files: list[str],
    agent_id: str | None = None,
) -> None:
    """Launch a detached `secfoo run` subprocess so backgrounded scans outlive `secfoo hook`."""
    if not recipe.skills:
        return
    resolved = _resolve_hook_agent(recipe, agent_id)
    # The detached run outlives this process and reads the list at startup,
    # so its directory is left for the OS temp cleaner.
    work_dir = Path(tempfile.mkdtemp(prefix="secfoo-hook-bg-"))
    argv = _build_detached_run_argv(recipe, cwd, changed_files, resolved, work_dir=work_dir)
    _spawn_detached_process(argv, stdout_target=subprocess.DEVNULL)


def _run_subprocess_with_budget(
    recipe: Recipe,
    cwd: str,
    changed_files: list[str],
    *,
    agent_id: str,
    budget_seconds: float,
) -> tuple[DelegateOutcome | None, bool]:
    """Launch one detached `secfoo run` subprocess and wait up to `budget_seconds`.

    Returns `(outcome, timed_out)`. When timed out, the subprocess continues running
    detached and `secfoo hook` exits immediately without waiting on any thread.
    """
    if not changed_files and recipe.scope in ("staged", "turn_changes"):
        return DelegateOutcome(passed=True, findings_count=0, summary="No changed files to scan."), False
    if not recipe.skills:
        return DelegateOutcome(passed=True, findings_count=0, summary="No skills configured."), False

    tmp_dir = Path(tempfile.mkdtemp(prefix="secfoo-hook-"))
    out_path = tmp_dir / "result.json"
    argv = _build_detached_run_argv(recipe, cwd, changed_files, agent_id, work_dir=tmp_dir)
    with out_path.open("wb") as out_handle:
        proc = _spawn_detached_process(argv, stdout_target=out_handle)
    if proc is None:
        return DelegateOutcome(passed=False, incomplete=True, summary="secfoo scan did not complete: spawn_failed"), False

    try:
        proc.wait(timeout=max(0.05, float(budget_seconds)))
    except subprocess.TimeoutExpired:
        return None, True

    try:
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        runs = payload.get("runs") if isinstance(payload, dict) else None
        if not isinstance(runs, list):
            return DelegateOutcome(passed=False, incomplete=True, summary="secfoo scan did not complete: invalid_output"), False
        return _evaluate_outcomes(runs, recipe, changed_files), False
    except (OSError, json.JSONDecodeError):
        return DelegateOutcome(passed=False, incomplete=True, summary=f"secfoo scan did not complete: exit_{proc.returncode}"), False
    finally:
        try:
            out_path.unlink(missing_ok=True)
            (tmp_dir / "changed-files.txt").unlink(missing_ok=True)
            tmp_dir.rmdir()
        except OSError:
            pass


def _run_callable_with_budget(
    runner: Callable[[Recipe, HookEvent, list[str]], DelegateOutcome],
    recipe: Recipe,
    event: HookEvent,
    changed_files: list[str],
    *,
    budget_seconds: float,
) -> tuple[DelegateOutcome | None, bool]:
    """Run a test/injected callable on a daemon thread (never blocks interpreter exit)."""
    done = threading.Event()
    box: dict[str, Any] = {}

    def _target() -> None:
        try:
            box["outcome"] = runner(recipe, event, changed_files)
        except Exception as exc:  # noqa: BLE001 -- fail-open by contract
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    if not done.wait(timeout=max(0.05, float(budget_seconds))):
        return None, True
    if "error" in box:
        raise box["error"]
    return box["outcome"], False


def execute_hook(
    recipe_id: str,
    *,
    declared_host: str | None = None,
    stdin_text: str = "",
    env: Mapping[str, str] | None = None,
    user_recipes_dir: Path | None = None,
    dedup_dir: Path | None = None,
    mcp_configured: bool = False,
    delegate_fn: Callable[[Recipe, HookEvent, list[str]], DelegateOutcome] | None = None,
    agent_override: str | None = None,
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
        if event.event == "pre_shell":
            cwd = recipe.resolve_shell_cwd(event.command, base_cwd=cwd)
        changed = (
            _files_for_staged_scope(cwd, event.command)
            if recipe.scope == "staged"
            else list(event.edited_paths)
        )
        diff_hash = hashlib.sha256("\n".join(sorted(changed) + [event.command]).encode()).hexdigest()[:16]
        active_dedup_dir = _default_dedup_dir() if dedup_dir is None else dedup_dir
        if not _claim_dedup_lock(
            active_dedup_dir,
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

        resolved_agent = _resolve_hook_agent(recipe, agent_override)
        budget = float(recipe.budget_seconds)
        if delegate_fn is not None:
            outcome, timed_out = _run_callable_with_budget(
                delegate_fn, recipe, event, changed, budget_seconds=budget
            )
            if timed_out:
                _spawn_background_scan(recipe, cwd, changed, agent_id=resolved_agent)
        else:
            outcome, timed_out = _run_subprocess_with_budget(
                recipe, cwd, changed, agent_id=resolved_agent, budget_seconds=budget
            )

        if timed_out or outcome is None:
            msg = (
                f"secfoo recipe '{recipe.id}' exceeded {recipe.budget_seconds}s budget; "
                "continuing in background."
            )
            out, code = render_for_host(
                effective_host,
                HookResult(decision="warn", event=event.event, message=msg, backgrounded=True),
            )
            return out, code, warning

        if not outcome.passed:
            decision = "warn" if outcome.incomplete else ("deny" if recipe.blocking else "warn")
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
