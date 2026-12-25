"""Hash a small window of source around a reported line for stable SAST identity.

Used by report/sast.py fingerprinting so two distinct issues in the same file
(CWE + path) stay separate even when the agent paraphrases titles, while the
same underlying code region keeps a stable key across rescans.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

# Lines before/after the reported line (inclusive window).
_CONTEXT_LINES = 4

# Collapse horizontal whitespace so formatting-only edits don't churn the hash.
_WS_RE = re.compile(r"[ \t]+")

_LEADING_SEP_RE = re.compile(r"^(?:\./|/)+")


def _normalize_snippet_line(line: str) -> str:
    return _WS_RE.sub(" ", line.rstrip())


def hash_code_region(workdir: Path, file_path: str, line: str | int | None) -> str | None:
    """Return SHA-256 hex of normalized source around `line`, or None if unavailable."""
    if line is None:
        return None
    try:
        center = int(str(line).strip())
    except ValueError:
        return None
    if center < 1:
        return None

    # Drop leading "./" and "/" segments, not every leading "." character:
    # ".env" and ".github/..." keep their dot.
    rel = _LEADING_SEP_RE.sub("", file_path.strip())
    if not rel or rel.startswith("..") or "/../" in rel:
        return None

    root = workdir.resolve()
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None
    if not target.is_file():
        return None

    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if "\x00" in text:
        return None

    lines = text.splitlines()
    start = max(center - 1 - _CONTEXT_LINES, 0)
    end = min(center - 1 + _CONTEXT_LINES + 1, len(lines))
    if start >= len(lines):
        return None

    window = "\n".join(_normalize_snippet_line(line) for line in lines[start:end])
    if not window.strip():
        return None
    return hashlib.sha256(window.encode("utf-8")).hexdigest()


def separate_shared_regions(findings: list[dict]) -> None:
    """Give findings on different lines different fingerprints when their code
    regions are the same text.

    In a file of up to 8 lines the window around two lines can be the whole
    file, and copied code repeats a window too. The first line keeps its
    fingerprint, so stored rows and baselines still match. Findings on the
    same line keep sharing one.
    """
    lines: dict[str, set[int]] = {}
    for finding in findings:
        if finding["code_region_hash"]:
            lines.setdefault(finding["fingerprint"], set()).add(int(finding["location_line"]))
    for finding in findings:
        if finding["code_region_hash"]:
            position = sorted(lines[finding["fingerprint"]]).index(int(finding["location_line"]))
            if position:
                raw = f"{finding['fingerprint']}|line:{position + 1}"
                finding["fingerprint"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
