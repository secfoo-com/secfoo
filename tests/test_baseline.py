"""#109: baseline file round-trip, expiry, and stale-entry checks."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from secfoo.baseline import (
    Baseline,
    BaselineError,
    BaselineEntry,
    entries_from_rows,
    stale_entries,
    title_for_row,
)
from secfoo.storage.repository import RunRepository


def _finding_repo(tmp_path: Path) -> RunRepository:
    db_path = tmp_path / "db.sqlite"
    repo = RunRepository(db_path=db_path)
    project_id = repo.upsert_project(identifier="/p", display_name="proj", kind="local")
    run_id = repo.get_run(repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
    )).id
    repo.upsert_sast_finding(
        project_id=project_id, fingerprint="a", current_ref="F1", title="SQLi", severity="High", cwe="CWE-89",
        owasp=None, verdict="Confirmed", location_file="app/db.py", location_line="4", cvss_vector=None,
        cvss_score=None, run_id=run_id,
    )
    return repo  # caller owns closing it


def test_baseline_round_trip_preserves_reason_and_title(tmp_path: Path):
    path = tmp_path / "nested" / "baseline.json"
    baseline = Baseline(entries={"a": BaselineEntry("a", "sast", "high", "SQLi", reason="issue 12")})
    baseline.write(path)
    loaded = Baseline.load(path)
    assert loaded.entries["a"].reason == "issue 12"
    assert loaded.matches("a") is not None
    assert loaded.matches("unknown") is None


def test_expired_entries_count_again_and_are_reported(tmp_path: Path):
    path = tmp_path / "baseline.json"
    Baseline(entries={
        "a": BaselineEntry("a", "sast", "high", "SQLi", expires="2020-01-01"),
        "b": BaselineEntry("b", "sast", "high", "XSS", expires="2999-01-01"),
    }).write(path)
    baseline = Baseline.load(path)
    assert [entry.fingerprint for entry in baseline.expired(today=date(2026, 1, 1))] == ["a"]
    assert set(baseline.active(today=date(2026, 1, 1))) == {"b"}
    assert baseline.matches("a", today=date(2026, 1, 1)) is None


def test_invalid_baseline_is_rejected_not_silently_ignored(tmp_path: Path):
    path = tmp_path / "baseline.json"
    path.write_text('{"entries": [{"fingerprint": "a", "expires": "tomorrow"}]}', encoding="utf-8")
    with pytest.raises(BaselineError, match="YYYY-MM-DD"):
        Baseline.load(path)


def test_check_reports_closed_and_missing_entries(tmp_path: Path):
    repo = _finding_repo(tmp_path)
    baseline = Baseline(entries={
        "a": BaselineEntry("a", "sast", "high", "SQLi"),
        "gone": BaselineEntry("gone", "sast", "high", "Deleted"),
    })
    # An open finding is not stale; the entry with no stored finding is.
    assert [(entry.fingerprint, state) for entry, state in stale_entries(repo, baseline)] == [
        ("gone", "missing")
    ]

    project_id = repo.find_project_id("/p")
    run_id = repo.list_sast_findings()[0].last_seen_run_id
    repo.close_stale_sast_findings(
        project_id=project_id, run_id=run_id, seen_fingerprints=[], closed_at="2026-01-01T00:00:00+00:00"
    )
    stale = stale_entries(repo, baseline)
    assert [(entry.fingerprint, state) for entry, state in stale] == [("a", "closed"), ("gone", "missing")]
    repo.close()


def test_entries_from_rows_skips_closed_findings():
    entries = entries_from_rows([
        ("sast", {"fingerprint": "a", "status": "open", "severity": "High", "title": "SQLi"}),
        ("sast", {"fingerprint": "b", "status": "closed", "severity": "Low", "title": "XSS"}),
    ], reason="known", expires="2999-01-01")
    assert [entry.fingerprint for entry in entries] == ["a"]
    assert entries[0].reason == "known"
    assert title_for_row("sca-reachability", {"package": "requests"}) == "requests"
