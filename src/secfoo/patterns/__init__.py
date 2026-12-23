"""The secure pattern catalogue: short, tested building blocks per language,
each mapped to the CWEs it prevents (#381).

A pattern is a Markdown file at `patterns/<language>/<topic>.md`. Its "Unsafe"
and "Safe" code blocks are the code `tests/patterns/` runs, so what an agent is
shown is what was tested. See docs/patterns.md for the format.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..skills.loader import SkillLoadError, _parse_frontmatter
from ..stack import Stack

PATTERNS_DIR = Path(__file__).parent

_REQUIRED = ("name", "cwe", "language", "frameworks", "min_versions", "source")
_CWE = re.compile(r"CWE-\d+")
_SECTION = re.compile(r"^## (Unsafe|Safe)\n+```\w+\n(.*?)^```$", re.MULTILINE | re.DOTALL)


class PatternLoadError(ValueError):
    """A pattern file is missing a field or a code block."""


@dataclass(frozen=True)
class Pattern:
    topic: str
    name: str
    cwes: tuple[str, ...]
    language: str
    # Empty when the pattern doesn't depend on a framework.
    frameworks: tuple[str, ...]
    min_versions: str
    source: str
    unsafe: str
    safe: str
    body: str


def _split(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def parse_pattern(text: str, *, topic: str, language: str) -> Pattern:
    where = f"{language}/{topic}.md"
    try:
        fields, body = _parse_frontmatter(text, source=where)
    except SkillLoadError as exc:
        raise PatternLoadError(str(exc)) from exc
    missing = [key for key in _REQUIRED if not fields.get(key)]
    if missing:
        raise PatternLoadError(f"{where}: missing front matter: {', '.join(missing)}")
    if fields["language"] != language:
        raise PatternLoadError(f"{where}: language is {fields['language']!r} but the file is under {language}/")
    cwes = _split(fields["cwe"])
    if not all(_CWE.fullmatch(cwe) for cwe in cwes):
        raise PatternLoadError(f"{where}: cwe must be a comma-separated list such as CWE-89, CWE-564")
    blocks = dict(_SECTION.findall(body))
    if set(blocks) != {"Unsafe", "Safe"}:
        raise PatternLoadError(f"{where}: needs an '## Unsafe' and a '## Safe' section, each starting with a code block")
    frameworks = _split(fields["frameworks"])
    return Pattern(
        topic=topic,
        name=fields["name"],
        cwes=cwes,
        language=language,
        frameworks=() if frameworks == ("any",) else frameworks,
        min_versions=fields["min_versions"],
        source=fields["source"],
        unsafe=blocks["Unsafe"],
        safe=blocks["Safe"],
        body=body,
    )


@lru_cache(maxsize=1)
def load_patterns() -> tuple[Pattern, ...]:
    """Every pattern shipped with secfoo, sorted by language and topic."""
    return tuple(
        parse_pattern(path.read_text(encoding="utf-8"), topic=path.stem, language=path.parent.name)
        for path in sorted(PATTERNS_DIR.glob("*/*.md"))
    )


def _applies(pattern: Pattern, frameworks: Iterable[str]) -> bool:
    return not pattern.frameworks or bool(set(pattern.frameworks) & set(frameworks))


def patterns_for_stack(stack: Stack) -> list[Pattern]:
    """The patterns for the languages and frameworks `detect_stack` found."""
    return [
        pattern
        for pattern in load_patterns()
        if pattern.language in stack.languages and _applies(pattern, stack.frameworks_for(pattern.language))
    ]


def find_patterns(key: str, *, language: str | None = None, framework: str | None = None) -> list[Pattern]:
    """Patterns for a CWE id or a topic, those made for `framework` first."""
    wanted = key.strip().lower()
    found = [
        pattern
        for pattern in load_patterns()
        if (wanted == pattern.topic or wanted in (cwe.lower() for cwe in pattern.cwes))
        and (language is None or pattern.language == language)
        and (framework is None or _applies(pattern, [framework]))
    ]
    return sorted(found, key=lambda pattern: framework not in pattern.frameworks)
