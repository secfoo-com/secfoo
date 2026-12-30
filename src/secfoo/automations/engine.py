"""Execution engine for `secfoo hook` (#242)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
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
from secfoo.automations.recipes import (
    _ENV_ASSIGN_RE,
    Recipe,
    _normalize_git_tokens,
    _split_shell_segments,
    get_recipe,
)

DEDUP_TTL_SECONDS = 30.0
DEDUP_IN_FLIGHT_MARGIN_SECONDS = 15.0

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


def _repo_root(cwd: str) -> tuple[str, str]:
    """`(root, prefix)` of the repository `cwd` is in, `prefix` being the path
    from the root down to `cwd` (`"backend/"`). `(cwd, "")` at the root itself
    or outside a repository."""
    lines = _run_git_lines(cwd, ["rev-parse", "--show-toplevel", "--show-prefix"])
    root, _, prefix = (lines[0] if lines else "").partition("\n")
    prefix = prefix.rstrip("\n")
    return (root, prefix) if root and prefix else (cwd, "")


def _staged_files(cwd: str) -> list[str]:
    # -z: otherwise git quotes paths with non-ASCII or special
    # characters ("caf\303\251.py"), which match no file.
    return _run_git_lines(cwd, ["diff", "--cached", "--name-only", "-z"]) or []


# `git commit` options that take a value. Short ones take it attached
# (`-mfix`) or as the next token (`-m fix`); long ones as `--opt=value` or the
# next token. `-u`/`--untracked-files` and `-S`/`--gpg-sign` take an optional
# value that must be attached, so the next token is never theirs.
_COMMIT_SHORT_VALUE_FLAGS = frozenset("mFCct")
_COMMIT_SHORT_OPTIONAL_FLAGS = frozenset("uS")
_COMMIT_LONG_VALUE_OPTS = frozenset(
    {
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--fixup",
        "--squash",
        "--cleanup",
        "--author",
        "--date",
        "--template",
        "--pathspec-from-file",
        "--trailer",
    }
)


def _git_invocations(command: str) -> list[tuple[str, list[str]]]:
    """(subcommand, args) for every `git` segment of a shell command line.

    Splits on `&&`, `;`, `|` and friends first, so `git commit -m x && git push`
    yields the commit and the push separately and neither swallows the other.
    """
    try:
        segments = _split_shell_segments(command)
    except ValueError:
        return []
    invocations: list[tuple[str, list[str]]] = []
    for segment in segments:
        idx = 0
        while idx < len(segment) and _ENV_ASSIGN_RE.match(segment[idx]):
            idx += 1
        tokens, _ = _normalize_git_tokens(segment[idx:])
        if len(tokens) >= 2 and tokens[0] == "git":
            invocations.append((tokens[1], tokens[2:]))
    return invocations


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


def _commit_files(cwd: str, args: list[str]) -> list[str]:
    """Files a `git commit <args>` will record, relative to the repository root."""
    commit_all = False
    include_staged = False
    paths: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok == "--":
            paths.extend(args[i:])
            break
        if tok.startswith("--"):
            name = tok.split("=", 1)[0]
            if name == "--all":
                commit_all = True
            elif name == "--include":
                include_staged = True
            elif name in _COMMIT_LONG_VALUE_OPTS and "=" not in tok:
                i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            # Combined short flags, read one at a time: in `-am msg` the `m`
            # takes the next token; in `-m'fix a bug'` everything after `m`
            # is its value, so the `a` in the message is not `-a`.
            for pos in range(1, len(tok)):
                flag = tok[pos]
                if flag == "a":
                    commit_all = True
                elif flag == "i":
                    include_staged = True
                elif flag in _COMMIT_SHORT_VALUE_FLAGS:
                    if pos == len(tok) - 1:
                        i += 1
                    break
                elif flag in _COMMIT_SHORT_OPTIONAL_FLAGS:
                    break
            continue
        paths.append(tok)
    if paths:
        # git reads these from cwd, but reports every other list from the root.
        _, prefix = _repo_root(cwd)
        if prefix:
            paths = [path if os.path.isabs(path) else posixpath.normpath(prefix + path) for path in paths]
        return [*_staged_files(cwd), *paths] if include_staged else paths
    if commit_all:
        tracked = _run_git_lines(cwd, ["diff", "--name-only", "-z", "HEAD"])
        if tracked is not None:
            return tracked
    return _staged_files(cwd)


def _files_for_staged_scope(cwd: str, command: str) -> list[str]:
    """Files a commit or push in ``command`` will send, for the staged scope.

    Relative to the repository root, like git's own lists, wherever ``cwd`` is.
    Falls back to the staged files when the command has no git commit or push
    (for example `gh pr create`).
    """
    files: list[str] = []
    matched = False
    for subcommand, args in _git_invocations(command):
        if subcommand == "commit":
            matched = True
            files.extend(_commit_files(cwd, args))
        elif subcommand == "push":
            matched = True
            files.extend(_push_diff_files(cwd))
    if not matched:
        return _staged_files(cwd)
    return list(dict.fromkeys(files))


def _staged_diff_bytes(cwd: str) -> bytes | None:
    try:
        proc = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "diff", "--cached", "--no-ext-diff", "--binary"],
            cwd=cwd or None,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("git diff --cached skipped: %s", exc)
    return None


def _compute_diff_hash(cwd: str, changed_files: list[str], command: str, *, scope: str) -> str:
    """Hash scope, command, changed paths, and file/diff contents for dedup keys."""
    hasher = hashlib.sha256()
    hasher.update(scope.encode("utf-8", errors="replace"))
    hasher.update(b"\0")
    hasher.update(command.encode("utf-8", errors="replace"))
    hasher.update(b"\0")
    for path in sorted(changed_files):
        hasher.update(path.encode("utf-8", errors="replace"))
        hasher.update(b"\0")

    if scope == "staged":
        diff_bytes = _staged_diff_bytes(cwd)
        if diff_bytes is not None:
            hasher.update(b"staged\0")
            hasher.update(diff_bytes)
        # `commit -a`, `commit <paths>` and `push` scan files outside the staged
        # diff, and a push sends commits: key on HEAD and the files' contents too.
        head = _run_git_lines(cwd, ["rev-parse", "-z", "HEAD"])
        if head:
            hasher.update(b"head\0")
            hasher.update(head[0].encode("utf-8", errors="replace"))
    base = Path(cwd or ".")
    for raw in sorted(changed_files):
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = base / candidate
        try:
            if candidate.is_file():
                hasher.update(raw.encode("utf-8", errors="replace"))
                hasher.update(b"\0")
                hasher.update(candidate.read_bytes())
                hasher.update(b"\0")
        except OSError:
            continue

    return hasher.hexdigest()[:16]


@dataclass(frozen=True)
class _DedupSlot:
    acquired: bool
    lock_file: Path
    result_file: Path
    token: str
    started_at: float
    expires_at: float = 0.0


def _read_lock_metadata(lock_file: Path) -> tuple[str, float | None, str]:
    """Return `(token, expires_at, state)` from a dedup lock file."""
    try:
        raw = lock_file.read_text(encoding="utf-8", errors="replace")
        loaded = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        # Treat unreadable or legacy plain-text lock files as metadata-less.
        logger.debug("dedup lock metadata unreadable: %s", exc)
        return "", None, ""
    if not isinstance(loaded, dict):
        return "", None, ""
    token = loaded["token"] if isinstance(loaded.get("token"), str) else ""
    raw_expires = loaded.get("expires_at")
    expires_at = (
        float(raw_expires)
        if isinstance(raw_expires, (int, float)) and not isinstance(raw_expires, bool)
        else None
    )
    state = loaded["state"] if isinstance(loaded.get("state"), str) else ""
    return token, expires_at, state


def _is_lock_expired(
    lock_file: Path,
    *,
    replay_ttl_seconds: float,
    now: float | None = None,
) -> bool:
    """Return True if *lock_file* is missing or past its active window."""
    ts = time.time() if now is None else now
    try:
        st = lock_file.stat()
    except OSError:
        return True
    _, expires_at, state = _read_lock_metadata(lock_file)
    if expires_at is not None:
        if ts >= expires_at:
            return True
        # Honor mtime aging on completed locks (e.g. legacy tooling or tests using os.utime).
        return state == "completed" and (ts - st.st_mtime) >= replay_ttl_seconds
    return (ts - st.st_mtime) >= replay_ttl_seconds


def _acquire_dedup_slot(
    dedup_dir: Path,
    *,
    recipe_id: str,
    session_ref: str,
    diff_hash: str,
    ttl_seconds: float = DEDUP_TTL_SECONDS,
    in_flight_ttl_seconds: float | None = None,
) -> _DedupSlot:
    """Acquire the dedup slot atomically, or return the active slot held by another run."""
    digest = hashlib.sha256(f"{recipe_id}\0{session_ref}\0{diff_hash}".encode()).hexdigest()[:24]
    lock_file = dedup_dir / f"{digest}.lock"
    result_file = dedup_dir / f"{digest}.result.json"
    token = uuid.uuid4().hex
    active_in_flight_ttl = ttl_seconds if in_flight_ttl_seconds is None else in_flight_ttl_seconds
    try:
        dedup_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        now = time.time()
        return _DedupSlot(True, lock_file, result_file, token, now, now + active_in_flight_ttl)

    for _ in range(2):
        now = time.time()
        try:
            fd = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                st = lock_file.stat()
            except OSError:
                continue
            if _is_lock_expired(lock_file, replay_ttl_seconds=ttl_seconds, now=now):
                result_file.unlink(missing_ok=True)
                lock_file.unlink(missing_ok=True)
                continue
            existing_token, existing_expires_at, _ = _read_lock_metadata(lock_file)
            expires_at = existing_expires_at if existing_expires_at is not None else st.st_mtime + ttl_seconds
            return _DedupSlot(False, lock_file, result_file, existing_token, st.st_mtime, expires_at)
        except OSError:
            return _DedupSlot(True, lock_file, result_file, token, now, now + active_in_flight_ttl)

        expires_at = now + active_in_flight_ttl
        try:
            payload = json.dumps(
                {
                    "token": token,
                    "started_at": now,
                    "expires_at": expires_at,
                    "state": "in_flight",
                    "pid": os.getpid(),
                }
            )
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        result_file.unlink(missing_ok=True)
        return _DedupSlot(True, lock_file, result_file, token, now, expires_at)

    now = time.time()
    return _DedupSlot(False, lock_file, result_file, "", now, now + ttl_seconds)


def _lock_owned_by(slot: _DedupSlot) -> bool:
    """Return True if *slot.lock_file* still carries *slot.token*."""
    current_token, _, _ = _read_lock_metadata(slot.lock_file)
    return bool(slot.token) and current_token == slot.token


def _store_dedup_result(
    slot: _DedupSlot,
    result: HookResult,
    *,
    replay_ttl_seconds: float = DEDUP_TTL_SECONDS,
) -> None:
    """Persist the completed HookResult atomically and shorten the lock to the replay TTL."""
    if not _lock_owned_by(slot):
        return
    payload = {
        "token": slot.token,
        "decision": result.decision,
        "event": result.event,
        "reason": result.reason,
        "message": result.message,
        "findings_count": result.findings_count,
        "backgrounded": result.backgrounded,
        "run_id": result.run_id,
    }
    tmp_result = slot.result_file.with_name(f".{slot.result_file.name}.{uuid.uuid4().hex}.tmp")
    tmp_lock = slot.lock_file.with_name(f".{slot.lock_file.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp_result.write_text(json.dumps(payload), encoding="utf-8")
        if not _lock_owned_by(slot):
            tmp_result.unlink(missing_ok=True)
            return
        os.replace(tmp_result, slot.result_file)
        completed_at = time.time()
        lock_payload = {
            "token": slot.token,
            "started_at": slot.started_at,
            "completed_at": completed_at,
            "expires_at": completed_at + replay_ttl_seconds,
            "state": "completed",
            "pid": os.getpid(),
        }
        tmp_lock.write_text(json.dumps(lock_payload), encoding="utf-8")
        if not _lock_owned_by(slot):
            tmp_lock.unlink(missing_ok=True)
            return
        os.replace(tmp_lock, slot.lock_file)
    except OSError as exc:
        logger.debug("dedup result write skipped: %s", exc)
        tmp_result.unlink(missing_ok=True)
        tmp_lock.unlink(missing_ok=True)


def _read_dedup_result(slot: _DedupSlot) -> HookResult | None:
    if not slot.result_file.is_file():
        return None
    try:
        data = json.loads(slot.result_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    stored_token = data.get("token")
    if slot.token and isinstance(stored_token, str) and stored_token != slot.token:
        return None
    return HookResult(
        decision=str(data.get("decision") or "allow"),
        event=str(data.get("event") or "pre_shell"),
        reason=str(data.get("reason") or ""),
        message=str(data.get("message") or ""),
        backgrounded=bool(data.get("backgrounded", False)),
        run_id=data.get("run_id") if isinstance(data.get("run_id"), str) else None,
        findings_count=int(data.get("findings_count") or 0),
    )


def _wait_for_dedup_result(
    slot: _DedupSlot,
    *,
    ttl_seconds: float,
    wait_seconds: float,
) -> HookResult | None:
    cached = _read_dedup_result(slot)
    if cached is not None:
        return cached
    deadline = time.monotonic() + max(0.0, wait_seconds)
    while time.monotonic() < deadline:
        cached = _read_dedup_result(slot)
        if cached is not None:
            return cached
        try:
            if not slot.lock_file.exists():
                return None
            if _is_lock_expired(slot.lock_file, replay_ttl_seconds=ttl_seconds):
                return None
        except OSError:
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.05, remaining))
    return _read_dedup_result(slot)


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
    dedup_ttl_seconds: float = DEDUP_TTL_SECONDS,
    dedup_wait_seconds: float | None = None,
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
        if recipe.scope == "staged":
            changed = _files_for_staged_scope(cwd, event.command)
            # Those paths start at the root, and a commit made in a
            # subdirectory can hold files from outside it: scan from the root.
            cwd, _ = _repo_root(cwd)
        elif event.event == "pre_shell" and not event.edited_paths:
            # A shell event carries no edited paths: scan what the push or PR sends (#345).
            changed = _push_diff_files(cwd)
            cwd, _ = _repo_root(cwd)
        else:
            changed = list(event.edited_paths)
        diff_hash = _compute_diff_hash(cwd, changed, event.command, scope=recipe.scope)
        active_dedup_dir = _default_dedup_dir() if dedup_dir is None else dedup_dir
        session_ref = event.session_id or "default"
        in_flight_ttl = max(float(recipe.budget_seconds) + DEDUP_IN_FLIGHT_MARGIN_SECONDS, dedup_ttl_seconds)
        slot = _acquire_dedup_slot(
            active_dedup_dir,
            recipe_id=recipe.id,
            session_ref=session_ref,
            diff_hash=diff_hash,
            ttl_seconds=dedup_ttl_seconds,
            in_flight_ttl_seconds=in_flight_ttl,
        )
        if not slot.acquired:
            wait_s = max(0.0, slot.expires_at - time.time()) if dedup_wait_seconds is None else dedup_wait_seconds
            cached = _wait_for_dedup_result(slot, ttl_seconds=dedup_ttl_seconds, wait_seconds=wait_s)
            if cached is not None:
                out, code = render_for_host(effective_host, cached)
                return out, code, warning

            still_active = False
            try:
                if slot.lock_file.exists():
                    still_active = not _is_lock_expired(slot.lock_file, replay_ttl_seconds=dedup_ttl_seconds)
            except OSError:
                still_active = False

            if not still_active:
                slot = _acquire_dedup_slot(
                    active_dedup_dir,
                    recipe_id=recipe.id,
                    session_ref=session_ref,
                    diff_hash=diff_hash,
                    ttl_seconds=dedup_ttl_seconds,
                    in_flight_ttl_seconds=in_flight_ttl,
                )
            if not slot.acquired:
                cached = _read_dedup_result(slot)
                if cached is not None:
                    out, code = render_for_host(effective_host, cached)
                    return out, code, warning
                if recipe.blocking:
                    msg = f"secfoo recipe '{recipe.id}' scan is already in progress; retry once it completes."
                    out, code = render_for_host(
                        effective_host,
                        HookResult(decision="deny", event=event.event, reason=msg, message=msg),
                    )
                    return out, code, warning
                msg = f"secfoo recipe '{recipe.id}' scan is already in progress."
                out, code = render_for_host(
                    effective_host,
                    HookResult(decision="warn", event=event.event, message=msg),
                )
                return out, code, warning

        stored = False

        def _finish(result: HookResult) -> tuple[str, int, str | None]:
            nonlocal stored
            _store_dedup_result(slot, result, replay_ttl_seconds=dedup_ttl_seconds)
            stored = True
            out, code = render_for_host(effective_host, result)
            return out, code, warning

        try:
            # 5. Mode selection: host (when MCP configured) vs delegate
            if recipe.default_mode == "host" and mcp_configured:
                run_id = uuid.uuid4().hex[:12]
                skills_str = ", ".join(recipe.skills)
                msg = (
                    f"Run secfoo skills ({skills_str}) on {len(changed)} file(s) "
                    f"and call submit_report (run_id={run_id})."
                )
                return _finish(HookResult(decision="warn", event=event.event, message=msg, run_id=run_id))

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
                return _finish(HookResult(decision="warn", event=event.event, message=msg, backgrounded=True))

            if not outcome.passed:
                decision = "warn" if outcome.incomplete else ("deny" if recipe.blocking else "warn")
                return _finish(
                    HookResult(
                        decision=decision,
                        event=event.event,
                        reason=outcome.summary or f"secfoo recipe {recipe.id!r} found {outcome.findings_count} issue(s)",
                        message=outcome.summary,
                        findings_count=outcome.findings_count,
                    )
                )

            return _finish(HookResult(decision="allow", event=event.event, message=outcome.summary))
        finally:
            if not stored and _lock_owned_by(slot):
                slot.lock_file.unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001 -- fail-open by contract
        print(f"[secfoo hook] fail-open error: {exc}", file=sys.stderr)
        return "", 0, str(exc)
