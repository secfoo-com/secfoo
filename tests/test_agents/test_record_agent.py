"""Regression tests for the shared real-CLI recorder's redaction helpers.

Fixtures are public evidence from the recording machine, not a place for local
usernames. These tests keep the home-directory scrub honest and make sure the
already-recorded Copilot transcripts stay free of those paths.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("record_agent", ROOT / "scripts" / "record_agent.py")
assert _spec is not None and _spec.loader is not None
record_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record_agent)

# One or two backslashes covers raw and JSON-escaped Windows paths; slash
# paths cover the macOS spelling Copilot prints inside its tool output.
HOME_PATH = re.compile(r"(?:[A-Za-z]:\\{1,4}Users\\{1,4}|/Users/)[A-Za-z0-9._-]+")


def test_scrub_home_replaces_raw_escaped_and_posix_paths(monkeypatch):
    # Pin the variants so the assertion does not depend on the CI machine's
    # actual home directory. Order matches record_agent._HOME_VARIANTS: the
    # drive-qualified slash form must be replaced before its /Users/ suffix.
    monkeypatch.setattr(
        record_agent,
        "_HOME_VARIANTS",
        (
            r"C:\Users\tester",
            "C:/Users/tester",
            r"C:\\Users\\tester",
            r"C:\\\\Users\\\\tester",
            "/Users/tester",
            "/home/tester",
        ),
    )
    text = (
        r"C:\Users\tester\src "
        "C:/Users/tester/src "
        r"C:\\Users\\tester\\src "
        r"C:\\\\Users\\\\tester\\\\src "
        "/Users/tester/src "
        "/home/tester/src "
        r"C:\Users\tester2\src "
        "/Users/tester2/src"
    )
    assert record_agent.scrub_home(text) == (
        r"~\src "
        "~/src "
        r"~\\src "
        r"~\\\\src "
        "~/src "
        "~/src "
        r"C:\Users\tester2\src "
        "/Users/tester2/src"
    )


def test_final_fixture_text_is_scrubbed_before_the_key_check(monkeypatch):
    """Fields that skip redact() (e.g. the CLI usage payload) are covered."""
    monkeypatch.setattr(
        record_agent,
        "_HOME_VARIANTS",
        (
            r"C:\Users\tester",
            "C:/Users/tester",
            r"C:\\Users\\tester",
            r"C:\\\\Users\\\\tester",
            "/Users/tester",
            "/home/tester",
        ),
    )
    payload = {
        "argv": [r"C:\Users\tester\usage.json"],
        "stdout": "/Users/tester/reports",
    }
    text = record_agent.scrub_home(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    assert "tester" not in text
    assert text.count("~") == 2
    record_agent.assert_no_keys(text, where="the complete fixture")


def test_copilot_recordings_contain_no_home_paths():
    fixtures = ROOT / "tests" / "fixtures" / "agents" / "copilot" / "1.0.117"
    paths = sorted(fixtures.glob("*.json"))
    assert len(paths) == 4

    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert HOME_PATH.search(text) is None, f"{path.name} still contains a home path"
