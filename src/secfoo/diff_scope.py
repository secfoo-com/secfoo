"""Diff-aware scans (#109): turn a git ref or a CI-supplied file list into
the set of paths a PR touched, and tag findings that sit outside that set.

The changed paths are computed once per target with
``git diff --name-status --merge-base``. Renames contribute *both* the old
and the new path: a finding in the pre-rename file must not be closed just
because the PR moved it. Callers get plain strings relative to the workdir,
normalised the same way ``repository.close_stale_findings`` normalises them.

Nothing here runs a scan or writes to the store. Bad refs and non-git
targets raise ``DiffScopeError`` before the runner does any work, so a typo
in a CI variable fails fast instead of quietly turning into a full scan.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from secfoo.report.markdown import FINDING, headings

SCOPE_CHANGED = "changed"
SCOPE_CONTEXT = "context"

_AUTHORIZED_SCOPE_MARKER = re.compile(r"\bscope\s*:\s*(changed|context)\b", re.IGNORECASE)


class DiffScopeError(ValueError):
    """A diff scope could not be resolved (non-git target or bad ref)."""


def _normalize(path: str) -> str:
    """Comparison form: forward slashes, no leading './' or '/', lowercase."""
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/").lower()


def normalize_paths(paths) -> list[str]:
    """Deduplicated, sorted changed paths. Order of the input is irrelevant."""
    return sorted({_normalize(path) for path in paths if path and path.strip()})


def changed_files_from_text(text: str) -> list[str]:
    """Parse the newline-separated list used by CI systems that already
    computed the diff. Blank lines, comments and surrounding quotes are
    ignored; paths keep their original case for display."""
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        paths.append(line.strip("\"'"))
    return paths


def is_git_worktree(workdir: Path) -> bool:
    try:
        result = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(workdir), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and result.stdout.strip() == "true"


def _verify_ref(workdir: Path, ref: str) -> None:
    if not ref or ref.startswith("-") or "\x00" in ref or "\n" in ref:
        raise DiffScopeError(f"Invalid --changed-since ref: {ref!r}")
    try:
        result = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(workdir), "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DiffScopeError(f"Could not check git ref {ref!r}: {exc}") from None
    if result.returncode != 0:
        raise DiffScopeError(f"Git ref {ref!r} does not exist in {workdir}")


def changed_paths_since(workdir: Path, ref: str) -> list[str]:
    """Paths changed between ``ref`` and HEAD, using the merge base so a
    long-lived feature branch does not pick up unrelated main-branch commits.

    The ``-z`` name-status format is used so paths with spaces or newlines
    survive intact. Rename/copy records emit both paths, which is what keeps
    findings in moved files alive in the structured findings lifecycle.
    """
    if not is_git_worktree(workdir):
        raise DiffScopeError(f"--changed-since needs a git repository: {workdir} is not a git worktree")
    _verify_ref(workdir, ref)
    try:
        result = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            [
                "git", "-C", str(workdir), "diff", "--name-status", "-z",
                "--merge-base", "--find-renames", "--end-of-options", ref,
            ],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DiffScopeError(f"Could not compute the diff against {ref!r}: {exc}") from None
    if result.returncode != 0:
        raise DiffScopeError(f"Could not compute the diff against {ref!r}: {result.stderr.strip()}")

    tokens = result.stdout.split("\x00")
    paths: list[str] = []
    index = 0
    while index < len(tokens):
        status = tokens[index].strip()
        index += 1
        if not status:
            continue
        kind = status[0].upper()
        if kind in {"R", "C"}:
            # R100\0old\0new\0 -- both sides matter for finding identity.
            if index + 1 < len(tokens):
                paths.extend((tokens[index], tokens[index + 1]))
                index += 2
            elif index < len(tokens):
                paths.append(tokens[index])
                index += 1
        elif kind in {"A", "M", "D", "T", "U", "X", "B"} and index < len(tokens):
            paths.append(tokens[index])
            index += 1
    if not paths:
        return []
    return normalize_paths(paths)


def validate_diff_scope(
    *,
    target: str | None,
    changed_since: str | None,
    changed_files: str | None,
    workdir: Path | None = None,
) -> None:
    """Fail before any agent runs when a scope makes no sense.

    ``--changed-files`` needs no git metadata, but still needs a local git
    target: the runner scopes the structured findings lifecycle by the
    changed paths, which is meaningless for a downloaded URL target.
    """
    if not changed_since and not changed_files:
        return
    if workdir is not None:
        if not is_git_worktree(workdir):
            raise DiffScopeError(f"--changed-since/--changed-files need a git repository: {workdir}")
        if changed_since:
            _verify_ref(workdir, changed_since)
        return
    # CLI-side pre-flight for local targets. Remote targets are validated by
    # the runner once the temporary clone exists.
    from secfoo.targets.resolver import TargetKind, resolve_target

    resolved = resolve_target(target)
    if resolved.kind is not TargetKind.LOCAL or resolved.path is None:
        if changed_since:
            raise DiffScopeError("--changed-since needs a local git checkout or a CI-supplied --changed-files list")
        return
    if not is_git_worktree(resolved.path):
        raise DiffScopeError(f"--changed-since/--changed-files need a git repository: {resolved.path}")
    if changed_since:
        _verify_ref(resolved.path, changed_since)


def resolved_changed_paths(
    *, workdir: Path, changed_since: str | None, changed_files: str | None
) -> list[str] | None:
    """Compute the scope inside the target workdir. ``None`` means a full
    scan; an empty list means a diff scan whose diff was empty (nothing to
    close, everything stays open)."""
    if changed_files:
        return normalize_paths(changed_files_from_text(changed_files))
    if changed_since:
        return changed_paths_since(workdir, changed_since)
    return None


def path_in_scope(path: str | None, changed_paths: list[str] | None) -> str:
    """``changed`` for a path touched by the diff, ``context`` otherwise.

    A directory prefix counts: a finding in ``app/db/query.py`` is in scope
    when the PR touched ``app/db``. A full scan has no context findings.
    """
    if changed_paths is None or not path:
        return SCOPE_CHANGED
    normalized = _normalize(path)
    for changed in changed_paths:
        if normalized == changed or normalized.startswith(changed + "/"):
            return SCOPE_CHANGED
    return SCOPE_CONTEXT


def scope_markers(report_text: str) -> dict[str, str]:
    """Explicit ``scope: context`` / ``scope: changed`` annotations in a
    report, keyed by the finding's register id or title. The prompt asks the
    agent to emit these; a human-written report can use them too."""
    markers: dict[str, str] = {}
    for heading in headings(report_text):
        if heading.level != 3 or not FINDING.match(heading.text):
            continue
        items = headings(report_text)
        position = next((i for i, item in enumerate(items) if item.start == heading.start), None)
        if position is None:
            continue
        end = next(
            (item.start for item in items[position + 1:] if item.start >= heading.end),
            len(report_text),
        )
        body = report_text[heading.end:end]
        match = _AUTHORIZED_SCOPE_MARKER.search(body)
        if match is None:
            continue
        title = re.sub(r"^#{1,6}\s*", "", heading.text)
        title = re.sub(r"^\[[A-Za-z]+\]\s*", "", title).strip().lower()
        # "### [High] F1: SQL injection" -> match the register title ("SQL
        # injection") as well as the full heading, whichever the skill used.
        title_without_id = re.sub(r"^[a-z]\d+\s*:\s*", "", title)
        markers[title] = match.group(1).lower()
        markers[title_without_id] = match.group(1).lower()
        id_match = re.match(r"^([a-z]\d+)\b", title)
        if id_match:
            markers[id_match.group(1)] = match.group(1).lower()
    return markers
