"""Diff-aware PR/branch file scoping for `--changed-since` and `--changed-files` (#109)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from secfoo.report.markdown import MalformedReportError, detail_blocks, parse_report
from secfoo.targets.resolver import TargetResolutionError

_SCOPE_LINE_RE = re.compile(r"\*\*Scope:\*\*\s*`?(changed|context)\b", re.IGNORECASE)
_PLAIN_SCOPE_RE = re.compile(r"(?:^|\n)\s*(?:-\s*)?scope\s*:\s*`?(changed|context)\b", re.IGNORECASE)


class ChangedScopeError(TargetResolutionError):
    """Raised when `--changed-since` or `--changed-files` cannot be resolved."""


def normalize_scope_path(path: str | None) -> str:
    """Normalize repo-relative POSIX paths for cross-platform diff matching."""
    cleaned = (path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _run_git(workdir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(workdir), *args],
            capture_output=True,
            text=True,
            # Paths come out as UTF-8 with -z; the Windows locale default
            # (cp1252) would garble non-ASCII names so they match no file.
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ChangedScopeError(f"git command failed in {workdir}: {exc}") from exc


def resolve_changed_since(workdir: Path, ref: str) -> list[str]:
    """Return sorted relative changed paths in `workdir` against merge-base with `ref`.

    Uses `--no-renames` so renamed files report both the old path (allowing
    stale findings on that path to close cleanly) and the new path. Uses
    `--relative` so a target that is a subdirectory of the repository gets
    paths relative to it, like `ls-files` and the finding paths, and only the
    changes inside it. Raises
    `ChangedScopeError` before any skill runs if `workdir` is not a git repo
    or `ref` does not resolve.
    """
    ref = (ref or "").strip()
    if not ref or ref.startswith("-"):
        raise ChangedScopeError(f"Invalid --changed-since git ref: {ref!r}")

    inside = _run_git(workdir, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        raise ChangedScopeError(f"--changed-since requires a git repository target; {workdir} is not a git repo.")

    verify = _run_git(workdir, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    if verify.returncode != 0:
        raise ChangedScopeError(f"Git ref {ref!r} does not exist in {workdir}.")

    diff = _run_git(workdir, "diff", "--name-only", "--no-renames", "--relative", "-z", "--merge-base", ref)
    if diff.returncode != 0:
        mb = _run_git(workdir, "merge-base", "HEAD", ref)
        if mb.returncode != 0 or not mb.stdout.strip():
            raise ChangedScopeError(f"Could not compute merge-base between HEAD and {ref!r} in {workdir}.")
        base_sha = mb.stdout.strip().splitlines()[0]
        diff = _run_git(workdir, "diff", "--name-only", "--no-renames", "--relative", "-z", base_sha)
        if diff.returncode != 0:
            raise ChangedScopeError(f"git diff failed for ref {ref!r}: {diff.stderr.strip()}")

    untracked = _run_git(workdir, "ls-files", "--others", "--exclude-standard", "-z")
    changed: set[str] = set()
    for token in diff.stdout.split("\0"):
        norm = normalize_scope_path(token)
        if norm:
            changed.add(norm)
    if untracked.returncode == 0:
        for token in untracked.stdout.split("\0"):
            norm = normalize_scope_path(token)
            if norm:
                changed.add(norm)
    return sorted(changed)


_GIT_ESCAPE_RE = re.compile(rb'\\([0-7]{3}|[abtnvfr"\\])')
_GIT_ESCAPES = {b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f", b"r": b"\r"}


def _unquote_git_path(line: str) -> str:
    """Undo the quoting git uses without `-z` for a path with a non-ASCII or
    special character: `"src/caf\\303\\251.py"` is `src/café.py`."""
    if len(line) < 2 or not (line.startswith('"') and line.endswith('"')):
        return line

    def replace(match: re.Match[bytes]) -> bytes:
        code = match.group(1)
        if len(code) == 3:
            return bytes([int(code, 8) & 0xFF])
        return _GIT_ESCAPES.get(code, code)

    return _GIT_ESCAPE_RE.sub(replace, line[1:-1].encode("utf-8")).decode("utf-8", errors="replace")


def load_changed_files(path: Path) -> list[str]:
    """Read newline-separated changed paths from `path`, preserving uniqueness.

    Takes the output of `git diff --name-only` as it is, also when PowerShell
    saved it with a byte order mark."""
    if not path.exists() or not path.is_file():
        raise ChangedScopeError(f"--changed-files path does not exist or is not a file: {path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ChangedScopeError(f"Unable to read --changed-files {path}: {exc}") from exc

    seen: set[str] = set()
    result: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        norm = normalize_scope_path(_unquote_git_path(stripped))
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


def extract_scope_from_block(body: str) -> str | None:
    """Parse an explicit `- **Scope:** context|changed` tag from a finding body."""
    match = _SCOPE_LINE_RE.search(body or "")
    if match:
        return match.group(1).lower()
    plain = _PLAIN_SCOPE_RE.search(body or "")
    if plain:
        return plain.group(1).lower()
    return None


def extract_scope_by_id(report_markdown: str) -> dict[str, str]:
    """Map finding ID (e.g. `F1`, `S2`) -> explicit `changed` or `context` scope."""
    try:
        parsed = parse_report(report_markdown)
    except MalformedReportError:
        return {}
    scopes: dict[str, str] = {}
    id_re = re.compile(r"^###\s*\[[^\]]+\]\s*([A-Za-z]+\d+)\s*:", re.IGNORECASE)
    for heading, body in detail_blocks(parsed):
        m = id_re.match(heading)
        if not m:
            continue
        scope = extract_scope_from_block(body)
        if scope:
            scopes[m.group(1)] = scope
    return scopes


def classify_finding_scope(
    paths: list[str],
    changed_files: list[str] | None,
    *,
    explicit_scope: str | None = None,
) -> str:
    """Return `'changed'` or `'context'` for one finding under a scoped run.

    The finding's own paths decide whenever it has any. The model's
    `Scope:` tag is used only for a finding without a location: the tag is
    model output, and text in the scanned PR could otherwise talk it into
    marking a finding in a changed file as `context`, taking it out of
    `--fail-scope changed`.
    """
    if changed_files is None:
        return "changed"
    normalized_paths = [normalize_scope_path(p) for p in paths if normalize_scope_path(p)]
    if not normalized_paths:
        return explicit_scope if explicit_scope in {"changed", "context"} else "changed"
    changed_set = {normalize_scope_path(p) for p in changed_files if normalize_scope_path(p)}
    return "changed" if any(p in changed_set for p in normalized_paths) else "context"
