"""Tells an exact package version from a range or a placeholder."""

from __future__ import annotations

import re

# "4.17.21", "v1.9.0", "2.0-M1", "1!2.0", "Finchley.SR1", "1.0.0+build.5"
_VERSION_CHARS_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]*")
_WILDCARD_PART_RE = re.compile(r"(?:^v?|\.)x(?:\.|$)", re.IGNORECASE)


def is_exact_version(version: str | None) -> bool:
    """True when `version` names one version. False for a range ("^4.17.0",
    ">=2.0", "4.x"), a placeholder ("unknown", "unpinned") or free text.

    OSV.dev must not be asked about the latter: instead of an error, it
    returns every advisory the package ever had.
    """
    text = (version or "").strip()
    return (
        _VERSION_CHARS_RE.fullmatch(text) is not None
        and any(char.isdigit() for char in text)
        and _WILDCARD_PART_RE.search(text) is None
    )
