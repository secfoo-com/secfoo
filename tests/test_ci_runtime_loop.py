"""Tests for the CI developer-stage runtime loop (#327)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from secfoo.cli import app
from secfoo.storage.repository import RunRepository, use_db_path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_ci_example_workflows_and_docs_exist() -> None:
    gha = REPO_ROOT / "examples" / "ci" / "github-actions-runtime-loop.yml"
    gl = REPO_ROOT / "examples" / "ci" / "gitlab-runtime-loop.yml"
    for wf in (gha, gl):
        assert wf.is_file(), f"Missing {wf}"
        text = wf.read_text(encoding="utf-8")
        assert "secfoo runtime watchlist" in text
        assert "SECFOO_SENSOR" in text
        assert "SECFOO_EVENTS_OUT" in text
        assert "secfoo runtime ingest" in text
        assert "secfoo findings export --format sarif" in text
        assert "secfoo findings check --fail-on" in text

    for doc_rel in ("docs/CI.md", "docs/RUNTIME.md"):
        doc_text = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert "Runtime evidence from your tests" in doc_text


def test_developer_stage_runtime_loop_end_to_end(tmp_path: Path) -> None:
    with use_db_path(tmp_path / "runs.db"):
        _run_loop(tmp_path)


def _run_loop(tmp_path: Path) -> None:
    # 1. Seed a project with an open high-severity SCA finding + OSV symbol data
    osv_record = {
        "id": "PYSEC-2026-0001",
        "aliases": ["CVE-2026-0001"],
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "demo_vuln_pkg"},
            "ecosystem_specific": {"affects": {"functions": ["demo_vuln_pkg.parse_input"]}},
        }],
    }
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/ci-demo", "ci-demo", "github")
        run_id = repo.get_run(
            repo.create_run(
                project_id=pid,
                skill_id="sca-reachability",
                skill_name="SCA",
                agent_id="claude",
                confluence_urls=[],
            )
        ).id
        repo.upsert_osv_lookup(ecosystem="PyPI", package="demo_vuln_pkg", version="1.0.0", vulns=[osv_record])
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="fp-ci-demo-1",
            run_id=run_id,
            current_ref="D1",
            package="demo_vuln_pkg",
            severity="high",
            ecosystem="Python",
            version="1.0.0",
            cve="CVE-2026-0001",
        )

    runner = CliRunner()

    # Gate before runtime evidence: passes with exit code 0
    pre_gate = runner.invoke(app, ["findings", "check", "--fail-on", "executed:high", "--project", str(pid)])
    assert pre_gate.exit_code == 0, pre_gate.output

    # 2. Build watchlist
    watchlist_path = tmp_path / "watchlist.json"
    wl_res = runner.invoke(app, ["runtime", "watchlist", "--project", "ci-demo", "--output", str(watchlist_path)])
    assert wl_res.exit_code == 0, wl_res.output
    assert watchlist_path.is_file()

    # 3. Run app test script under the Secfoo Python probe writing SECFOO_EVENTS_OUT
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "demo_vuln_pkg.py").write_text(
        "def parse_input(val: str) -> str:\n    return val.strip()\n",
        encoding="utf-8",
    )
    (app_dir / "test_demo.py").write_text(
        "import demo_vuln_pkg\nassert demo_vuln_pkg.parse_input(' hi ') == 'hi'\n",
        encoding="utf-8",
    )
    events_template = str(tmp_path / "events-{pid}.ndjson")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SECFOO_")}
    env.update({
        "PYTHONPATH": os.pathsep.join([str(app_dir), str(REPO_ROOT / "src")]),
        "SECFOO_SENSOR": "1",
        "SECFOO_ENV": "ci",
        "SECFOO_WATCHLIST": str(watchlist_path),
        "SECFOO_EVENTS_OUT": events_template,
        "SECFOO_FLUSH_INTERVAL": "0.1",
        "SECFOO_APP_ROOT": str(app_dir),
    })
    proc = subprocess.run(
        [sys.executable, "-m", "secfoo.sensor", "test_demo.py"],
        cwd=str(app_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    event_files = list(tmp_path.glob("events-*.ndjson"))
    assert event_files, "Expected probe to emit SECFOO_EVENTS_OUT file"

    # 4. Ingest emitted events
    for ef in event_files:
        ing_res = runner.invoke(app, ["runtime", "ingest", str(ef), "--project", "ci-demo"])
        assert ing_res.exit_code == 0, ing_res.output

    # 5. Export SARIF with runtime priority and verify gate trips (exit 4)
    sarif_path = tmp_path / "runtime.sarif"
    exp_res = runner.invoke(
        app,
        ["findings", "export", "--format", "sarif", "--runtime-priority", "--project", str(pid), "--output", str(sarif_path)],
    )
    assert exp_res.exit_code == 0, exp_res.output
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert results, "Expected SARIF results"
    rt = results[0]["properties"]["secfoo"]["runtime"]
    assert rt["state"] in ("executed", "reached")
    assert rt.get("hits", rt.get("hit_count", 0)) >= 1

    post_gate = runner.invoke(app, ["findings", "check", "--fail-on", "executed:high", "--project", str(pid)])
    assert post_gate.exit_code == 4, post_gate.output
