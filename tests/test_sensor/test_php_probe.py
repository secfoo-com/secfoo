"""Tests for PHP runtime probe, Composer inventory, and #73 conformance (#78)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from secfoo.runtime.conformance.kit import run_kit
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository

REPO_ROOT = Path(__file__).resolve().parents[2]
PREPEND_PHP = REPO_ROOT / "php" / "secfoo-probe" / "prepend.php"
LARAVEL_DIR = REPO_ROOT / "php" / "examples" / "laravel-sample"
SYMFONY_DIR = REPO_ROOT / "php" / "examples" / "symfony-sample"


def _find_php() -> str | None:
    found = shutil.which("php")
    if found:
        return found
    candidate = Path("C:/Users/sanja/.php/php.exe")
    if candidate.exists():
        return str(candidate)
    return None


PHP_EXE = _find_php()


@pytest.mark.skipif(PHP_EXE is None, reason="PHP 8 toolchain not installed")
@pytest.mark.parametrize(
    ("app_dir", "expected_route"),
    [
        (LARAVEL_DIR, "GET /users/{id}"),
        (SYMFONY_DIR, "POST /orders/{id}"),
    ],
)
def test_php_probe_passes_conformance_kit_and_sqlite_ingest(
    tmp_path: Path, app_dir: Path, expected_route: str
) -> None:
    assert PHP_EXE is not None
    app_php = app_dir / "app.php"

    results = run_kit(
        [PHP_EXE, "-d", f"auto_prepend_file={PREPEND_PHP}", str(app_php)],
        symbol="Acme\\Html\\Sanitizer::clean",
        ecosystem="Packagist",
        max_call_overhead_us=50.0,
        loop_calls=50000,
    )
    failed = [r for r in results if not r.passed]
    assert not failed, f"Conformance failures for {app_dir.name}: {[(r.name, r.detail) for r in failed]}"

    # Also verify Composer installed.json lazy autoload inventory + #53 SQLite ingest + route privacy
    ev_out = tmp_path / f"{app_dir.name}-events.ndjson"
    env = os.environ.copy()
    env.update(
        {
            "SECFOO_SENSOR": "1",
            "SECFOO_EVENTS_OUT": str(ev_out),
            "SECFOO_APP_ROOT": str(app_dir),
            "SECFOO_WATCH": "Acme\\Html\\Sanitizer::clean",
            "SECFOO_CONFORMANCE_STEP": "request",
        }
    )
    proc = subprocess.run(
        [PHP_EXE, "-d", f"auto_prepend_file={PREPEND_PHP}", str(app_php)],
        cwd=app_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    raw_lines = ev_out.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in raw_lines if line.strip()]

    loads = [e for e in events if e.get("type") == "load"]
    assert any(
        e["ecosystem"] == "Packagist" and e["package"] == "acme/html-sanitizer" and e["version"] == "1.2.3.0"
        for e in loads
    )
    hits = [e for e in events if e.get("type") == "hit"]
    assert hits and hits[0]["route"] == expected_route and hits[0]["auth"] == "authenticated"
    assert "8675309" not in ev_out.read_text(encoding="utf-8")
    assert "s3cr3t-SENTINEL-73" not in ev_out.read_text(encoding="utf-8")

    # Ingest into SQLite via #53
    with RunRepository(tmp_path / "secfoo.db") as repo:
        pid = repo.upsert_project("https://github.com/acme/php-svc", "php-svc", "github")
        run_uuid = repo.create_run(
            project_id=pid,
            skill_id="sca-reachability",
            skill_name="SCA",
            agent_id="claude",
            confluence_urls=[],
        )
        run_id = repo.get_run(run_uuid).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="Acme\\Html\\Sanitizer::clean",
            run_id=run_id,
            current_ref="P1",
            package="acme/html-sanitizer",
            severity="high",
            version="1.2.3.0",
            ecosystem="Packagist",
            reachability="Not reachable",
        )
        evidence_lines = [
            json.dumps(e) for e in events if e.get("type") in {"session", "load", "hit"}
        ]
        report = ingest_events(repo.connection, pid, evidence_lines)
        assert report.stored >= 3
        assert not report.skipped
