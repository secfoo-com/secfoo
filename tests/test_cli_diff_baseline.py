"""#109 CLI surface: diff flags, --fail-scope, baseline gates, baseline commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secfoo.baseline import Baseline, BaselineEntry
from secfoo.cli import app
from secfoo.diff_scope import DiffScopeError
from secfoo.runner import GateFinding, RunOutcome
from secfoo.settings import Defaults, SecfooConfig
from secfoo.storage.repository import RunRepository

runner = CliRunner()


def _no_config(monkeypatch):
    monkeypatch.setattr("secfoo.cli.load_config", lambda: SecfooConfig(defaults=Defaults(), mcp_servers=[]))


def _outcome(findings=()) -> RunOutcome:
    return RunOutcome(
        run_uuid="u1", skill_id="sast", skill_name="SAST", agent_id="claude", status="success",
        exit_code=0, duration_seconds=1.0, report_path="/tmp/r.md", gate_findings=tuple(findings),
        critical_count=0, high_count=len(findings),
    )


def _seed_findings(monkeypatch, tmp_path: Path):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    repo = RunRepository(db_path=db_path)
    project_id = repo.upsert_project(identifier="/p", display_name="proj", kind="local")
    run_id = repo.get_run(repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
    )).id
    repo.upsert_sast_finding(
        project_id=project_id, fingerprint="abc123", current_ref="F1", title="SQLi", severity="High",
        cwe="CWE-89", owasp=None, verdict="Confirmed", location_file="app/db.py", location_line="4",
        cvss_vector=None, cvss_score=None, run_id=run_id,
    )
    repo.close()


def test_changed_flags_are_forwarded_to_the_runner(monkeypatch):
    _no_config(monkeypatch)
    captured = {}

    def fake_execute(**kwargs):
        captured.update(kwargs)
        return [_outcome()]

    monkeypatch.setattr("secfoo.cli.execute_runs", fake_execute)
    result = runner.invoke(app, [
        "run", "--skill", "sast", "--agent", "claude", "--changed-files", "app/db.py\napp/views.py",
        "--json",
    ])
    assert result.exit_code == 0, result.output
    assert captured["changed_files"] == "app/db.py\napp/views.py"
    assert "changed_files" in json.loads(result.stdout)["diff_scope"]


def test_fail_scope_changed_ignores_context_findings(monkeypatch):
    _no_config(monkeypatch)
    findings = [
        GateFinding("high", "SQLi", "abc", "changed"),
        GateFinding("high", "XSS in untouched file", "def", "context"),
    ]
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kwargs: [_outcome(findings)])
    base = ["run", "--skill", "sast", "--agent", "claude", "--fail-on", "high"]

    all_result = runner.invoke(app, base + ["--json"])
    assert json.loads(all_result.stdout)["gates"]["findings"]["count"] == 2

    changed_result = runner.invoke(app, base + ["--fail-scope", "changed", "--json"])
    document = json.loads(changed_result.stdout)
    assert document["gates"]["findings"] == {
        "threshold": "high", "count": 1, "passed": False, "scope": "changed",
    }


def test_baseline_excludes_active_entries_but_expired_ones_count(monkeypatch, tmp_path: Path):
    _no_config(monkeypatch)
    path = tmp_path / "baseline.json"
    Baseline(entries={
        "abc": BaselineEntry("abc", "sast", "high", "SQLi", reason="issue 42"),
        "def": BaselineEntry("def", "sast", "high", "XSS", expires="2020-01-01"),
    }).write(path)
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kwargs: [_outcome([
        GateFinding("high", "SQLi", "abc"), GateFinding("high", "XSS", "def"),
    ])])
    result = runner.invoke(app, [
        "run", "--skill", "sast", "--agent", "claude", "--fail-on", "high",
        "--baseline", str(path), "--json",
    ])
    document = json.loads(result.stdout)
    assert document["gates"]["findings"]["count"] == 1  # only the expired entry
    assert document["gates"]["findings"]["expired_entries"] == ["def"]
    assert document["baseline"]["active_entries"] == 1
    assert "expired" in (result.stdout + result.stderr)


def test_usage_errors_are_reported_before_a_run(monkeypatch, tmp_path: Path):
    _no_config(monkeypatch)
    called = []
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kwargs: called.append(1) or [_outcome()])
    result = runner.invoke(app, [
        "run", "--skill", "sast", "--changed-since", "main", "--changed-files", "app/db.py",
    ])
    assert result.exit_code == 2
    assert "mutually exclusive" in result.output

    def reject(**kwargs):
        raise DiffScopeError("bad ref")

    monkeypatch.setattr("secfoo.cli.validate_diff_scope", reject)
    result = runner.invoke(app, ["run", "--skill", "sast", "--changed-since", "missing"])
    assert result.exit_code == 2
    assert "bad ref" in result.output
    assert called == []


def test_baseline_write_and_check_round_trip(monkeypatch, tmp_path: Path):
    _seed_findings(monkeypatch, tmp_path)
    path = tmp_path / ".secfoo" / "baseline.json"
    written = runner.invoke(app, [
        "findings", "baseline", "write", str(path), "--reason", "triaged", "--expires", "2999-01-01",
    ])
    assert written.exit_code == 0, written.output
    baseline = Baseline.load(path)
    assert baseline.entries["abc123"].reason == "triaged"

    checked = runner.invoke(app, ["findings", "baseline", "check", str(path)])
    assert checked.exit_code == 0, checked.output
    assert "nothing to prune" in checked.output

    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    run_id = repo.list_sast_findings()[0].last_seen_run_id
    repo.close_stale_sast_findings(
        project_id=repo.find_project_id("/p"), run_id=run_id, seen_fingerprints=[],
        closed_at="2026-01-01T00:00:00+00:00",
    )
    repo.close()
    checked = runner.invoke(app, ["findings", "baseline", "check", str(path)])
    assert "closed" in checked.output


def test_export_annotates_baseline_state_in_jsonl_and_sarif(monkeypatch, tmp_path: Path):
    _seed_findings(monkeypatch, tmp_path)
    path = tmp_path / "baseline.json"
    Baseline(entries={"abc123": BaselineEntry("abc123", "sast", "high", "SQLi", reason="known")}).write(path)

    jsonl = runner.invoke(app, ["findings", "export", "--baseline", str(path)])
    assert jsonl.exit_code == 0, jsonl.output
    record = json.loads(jsonl.stdout)
    assert record["baselineState"] == "unchanged"
    assert record["baseline"] == {"reason": "known", "expires": None}

    sarif = runner.invoke(app, ["findings", "export", "--format", "sarif", "--baseline", str(path)])
    assert sarif.exit_code == 0, sarif.output
    assert json.loads(sarif.stdout)["runs"][0]["results"][0]["baselineState"] == "unchanged"

    no_baseline = runner.invoke(app, ["findings", "export", "--baseline", str(path), "--status", "closed"])
    assert no_baseline.stdout == ""


def test_run_rejects_a_bad_baseline_file(monkeypatch, tmp_path: Path):
    _no_config(monkeypatch)
    path = tmp_path / "bad.json"
    path.write_text("{}", encoding="utf-8")
    result = runner.invoke(app, ["run", "--skill", "sast", "--baseline", str(path)])
    assert result.exit_code == 2
    assert "entries" in result.output
