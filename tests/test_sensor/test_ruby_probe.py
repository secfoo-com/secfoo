"""#77: Ruby runtime probe (TracePoint) tests and #73 conformance."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 -- runs Ruby probe tests and conformance kit
from pathlib import Path

import pytest

from secfoo.runtime.conformance.kit import run_kit
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository

ROOT = Path(__file__).resolve().parents[2]
RUBY_DIR = ROOT / "ruby" / "secfoo-probe"
PROBE_ENTRY = RUBY_DIR / "secfoo_probe.rb"
CONFORMANCE_APP = RUBY_DIR / "examples" / "conformance_app.rb"
UNIT_TEST = RUBY_DIR / "test" / "probe_test.rb"


def _find_ruby() -> str | None:
    override = os.environ.get("SECFOO_RUBY_BIN")
    if override and Path(override).is_file():
        return override
    return shutil.which("ruby")


RUBY_BIN = _find_ruby()
requires_ruby = pytest.mark.skipif(not RUBY_BIN, reason="ruby not installed on PATH")


@requires_ruby
def test_ruby_unit_tests_pass():
    proc = subprocess.run(  # nosec B603
        [RUBY_BIN, str(UNIT_TEST)],
        cwd=RUBY_DIR,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "0 failures, 0 errors" in proc.stdout


@requires_ruby
def test_ruby_probe_passes_conformance_kit():
    cmd = [RUBY_BIN, f"-r{PROBE_ENTRY}", str(CONFORMANCE_APP)]
    results = run_kit(
        cmd,
        symbol="Demo::Vulnerable.parse",
        ecosystem="RubyGems",
        loop_calls=200_000,
    )
    failures = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)


@requires_ruby
def test_ruby_events_ingest_route_and_privacy(tmp_path: Path):
    watchlist = tmp_path / "watchlist.json"
    watchlist.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-12-03T00:00:00Z",
                "entries": [
                    {
                        "finding_fingerprint": "fp-ruby-1",
                        "advisory": "GHSA-test-ruby",
                        "ecosystem": "RubyGems",
                        "package": "demo-gem",
                        "version": "1.0.0",
                        "granularity": "symbol",
                        "symbols": ["Demo::Vulnerable.parse"],
                        "source": "osv",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    events_file = tmp_path / "events.ndjson"
    env = {
        **os.environ,
        "SECFOO_SENSOR": "1",
        "SECFOO_WATCHLIST": str(watchlist),
        "SECFOO_EVENTS_OUT": str(events_file),
        "SECFOO_CONFORMANCE_STEP": "request",
        "SECFOO_CONFORMANCE_SENTINEL": "s3cr3t-SENTINEL-73",
    }
    env.pop("SECFOO_SENSOR_ADDR", None)

    proc = subprocess.run(  # nosec B603
        [RUBY_BIN, f"-r{PROBE_ENTRY}", str(CONFORMANCE_APP)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    raw_text = events_file.read_text(encoding="utf-8")
    assert "s3cr3t-SENTINEL-73" not in raw_text
    assert "/users/8675309" not in raw_text

    lines = [line for line in raw_text.splitlines() if line.strip()]
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("/app", "ruby-app", "local")
        run_id = repo.get_run(
            repo.create_run(
                project_id=pid,
                skill_id="sca-reachability",
                skill_name="SCA",
                agent_id="claude",
                confluence_urls=[],
            )
        ).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="fp-ruby-1",
            run_id=run_id,
            current_ref="D1",
            package="demo-gem",
            severity="High",
        )
        report = ingest_events(repo.connection, pid, lines)
        assert report.skipped == []
        assert report.hits == 1
        row = repo.connection.execute(
            "SELECT symbol, route, auth, count FROM runtime_evidence WHERE finding_fingerprint = 'fp-ruby-1'"
        ).fetchone()
        assert tuple(row) == ("Demo::Vulnerable.parse", "GET /users/{id}", "authenticated", 1)
