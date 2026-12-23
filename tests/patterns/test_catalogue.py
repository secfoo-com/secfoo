from __future__ import annotations

import pytest

from secfoo.patterns import (
    PatternLoadError,
    find_patterns,
    load_patterns,
    parse_pattern,
    patterns_for_stack,
)
from secfoo.stack import Stack

VALID = """---
name: Example
cwe: CWE-89, CWE-564
language: python
frameworks: any
min_versions: Python 3.10
source: https://example.com/
---
Why.

## Unsafe

```python
x = 1
```

## Safe

```python
x = 2
```
"""


def _topics(patterns) -> set[str]:
    return {pattern.topic for pattern in patterns}


def test_parse_reads_the_fields_and_both_code_blocks() -> None:
    pattern = parse_pattern(VALID, topic="example", language="python")
    assert (pattern.cwes, pattern.frameworks) == (("CWE-89", "CWE-564"), ())
    assert (pattern.unsafe, pattern.safe) == ("x = 1\n", "x = 2\n")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("source: https://example.com/\n", "", "missing front matter: source"),
        ("CWE-89, CWE-564", "SQL injection", "cwe must be"),
        ("language: python", "language: go", "the file is under python/"),
        ("## Safe", "## Better", "needs an '## Unsafe' and a '## Safe' section"),
        ("---\nname", "name", "missing frontmatter block"),
    ],
)
def test_a_bad_file_is_refused_with_its_name(old: str, new: str, message: str) -> None:
    with pytest.raises(PatternLoadError, match=message) as error:
        parse_pattern(VALID.replace(old, new, 1), topic="example", language="python")
    assert str(error.value).startswith("python/example.md: ")


def test_every_shipped_pattern_is_short_and_cites_a_source() -> None:
    assert load_patterns()
    for pattern in load_patterns():
        assert pattern.source.startswith("https://"), pattern.topic
        assert len(pattern.body.splitlines()) <= 80, f"{pattern.topic} is too long to hand to an agent"


def test_only_patterns_for_the_detected_stack_are_returned() -> None:
    django = patterns_for_stack(Stack(languages=["python"], frameworks={"python": ["django"]}))
    assert "parameterized-queries" in _topics(django)
    assert "route-authorization" not in _topics(django)
    fastapi = patterns_for_stack(Stack(languages=["python"], frameworks={"python": ["fastapi"]}))
    assert "route-authorization" in _topics(fastapi)
    assert patterns_for_stack(Stack(languages=["go"])) == []


def test_find_by_cwe_or_topic() -> None:
    assert _topics(find_patterns("cwe-89")) == {"parameterized-queries"}
    assert _topics(find_patterns("password-hashing", language="python")) == {"password-hashing"}
    assert find_patterns("CWE-639", framework="django") == []
    assert find_patterns("CWE-89", language="go") == []
    assert find_patterns("CWE-8") == []
