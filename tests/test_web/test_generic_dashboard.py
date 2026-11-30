"""End-to-end tests for dynamic custom skill dashboards (#92)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secfoo.runner import update_generic_findings
from secfoo.storage.repository import SCHEMA_INDEXES_PATH, SCHEMA_PATH, RunRepository
from secfoo.web.app import create_app
from secfoo.web.top_findings import build_top_findings

_RUN1_REPORT = """# API Hygiene Report

## Summary
**Overall risk rating:** High

## Findings Register
| ID | Finding | Severity | CWE | Verdict |
|----|---------|----------|-----|---------|
| F1 | Unbounded GraphQL depth | High | CWE-400 | Confirmed |
| F2 | Missing rate limit on reset | Medium | CWE-307 | Likely |
| F3 | Urgent schema exposure | Urgent | None | Confirmed |

## Findings

### [HIGH] F1: Unbounded GraphQL depth
**Verdict:** Confirmed
Arbitrarily nested queries trigger OOM. <script>alert(1)</script>

### [MEDIUM] F2: Missing rate limit on reset
**Verdict:** Likely
Brute force risk on password reset.

### [URGENT] F3: Urgent schema exposure
**Verdict:** Confirmed
Introspection left enabled in production.
"""

_RUN2_REPORT = """# API Hygiene Report

## Summary
**Overall risk rating:** Medium

## Findings Register
| ID | Finding | Severity | CWE | Verdict |
|----|---------|----------|-----|---------|
| F1 | Unbounded GraphQL depth | High | CWE-400 | Confirmed |

## Findings

### [HIGH] F1: Unbounded GraphQL depth
**Verdict:** Confirmed
Still present in gateway.
"""

_MALFORMED_REPORT = """This model ignored instructions completely and wrote plain text without headings."""


@pytest.fixture
def env(tmp_path, monkeypatch, _isolated_custom_skills):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return {
        "db_path": db_path,
        "home": _isolated_custom_skills,
        "reports_dir": reports_dir,
    }


def _write_custom_skill(home: Path, skill_id: str, *, extra: str = "") -> Path:
    skills_dir = home / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    p = skills_dir / f"{skill_id}.md"
    p.write_text(
        f"---\nid: {skill_id}\nname: {skill_id.replace('-', ' ').title()}\n"
        f"description: Custom skill\nversion: 1\n{extra}---\n\nInspect target.\n",
        encoding="utf-8",
    )
    return p


def _record_run(
    repo: RunRepository,
    reports_dir: Path,
    *,
    project_id: int,
    skill_id: str,
    skill_name: str,
    report_name: str,
    markdown: str,
    critical: int = 0,
    high: int = 0,
    medium: int = 0,
    low: int = 0,
    info: int = 0,
    run_lifecycle: bool = True,
) -> tuple[str, int]:
    report_path = reports_dir / report_name
    report_path.write_text(markdown, encoding="utf-8")
    run_uuid = repo.create_run(
        project_id=project_id,
        skill_id=skill_id,
        skill_name=skill_name,
        agent_id="claude",
        confluence_urls=[],
    )
    repo.complete_run(
        run_uuid,
        status="success",
        exit_code=0,
        duration_seconds=1.2,
        report_path=str(report_path),
        prompt_path=None,
        stderr_excerpt=None,
        critical_count=critical,
        high_count=high,
        medium_count=medium,
        low_count=low,
        info_count=info,
    )
    run = repo.get_run(run_uuid)
    if run_lifecycle:
        update_generic_findings(
            repo, skill_id=skill_id, project_id=project_id, run_id=run.id, report_text=markdown
        )
    return run_uuid, run.id


def test_generic_dashboard_lifecycle_filters_detail_and_custom_severity(env):
    _write_custom_skill(env["home"], "api-hygiene")
    client = TestClient(create_app())

    with RunRepository() as repo:
        p1 = repo.upsert_project("https://github.com/acme/api", "acme/api", "github")
        p2 = repo.upsert_project("https://github.com/acme/web", "acme/web", "github")
        _record_run(
            repo,
            env["reports_dir"],
            project_id=p1,
            skill_id="api-hygiene",
            skill_name="Api Hygiene",
            report_name="r1.md",
            markdown=_RUN1_REPORT,
            high=1,
            medium=1,
        )
        # Run 2 drops F2 and F3 -> they close automatically while F1 remains open
        _record_run(
            repo,
            env["reports_dir"],
            project_id=p1,
            skill_id="api-hygiene",
            skill_name="Api Hygiene",
            report_name="r2.md",
            markdown=_RUN2_REPORT,
            high=1,
        )
        # Run 3 re-introduces F2 and F3 -> both reopen!
        _record_run(
            repo,
            env["reports_dir"],
            project_id=p1,
            skill_id="api-hygiene",
            skill_name="Api Hygiene",
            report_name="r3.md",
            markdown=_RUN1_REPORT,
            high=1,
            medium=1,
        )
        # Run 2 again closes F2 and F3 cleanly for open/closed tab verification
        _record_run(
            repo,
            env["reports_dir"],
            project_id=p1,
            skill_id="api-hygiene",
            skill_name="Api Hygiene",
            report_name="r4.md",
            markdown=_RUN2_REPORT,
            high=1,
        )
        # Second project with off-format report -> surfaces visible warning
        _record_run(
            repo,
            env["reports_dir"],
            project_id=p2,
            skill_id="api-hygiene",
            skill_name="Api Hygiene",
            report_name="bad.md",
            markdown=_MALFORMED_REPORT,
        )

    resp = client.get("/activities/api-hygiene")
    assert resp.status_code == 200
    html = resp.text
    assert "Open (1)" in html
    assert "Closed (2)" in html
    assert "Unbounded GraphQL depth" in html
    assert "Overall risk rating distribution" in html
    assert "Report did not follow the output contract" in html
    assert "Findings trend (newest 5 runs)" in html

    # Closed tab shows F2 and custom-severity F3 ('Urgent' bucket present in filter options too)
    closed_resp = client.get("/activities/api-hygiene?status=closed")
    assert closed_resp.status_code == 200
    assert "Missing rate limit on reset" in closed_resp.text
    assert "Urgent schema exposure" in closed_resp.text
    assert 'value="urgent"' in closed_resp.text

    # Severity / verdict / query / project filters
    assert "Urgent schema exposure" in client.get("/activities/api-hygiene?status=closed&severity=urgent").text
    assert "Unbounded GraphQL depth" not in client.get("/activities/api-hygiene?q=NoMatchHere").text
    assert "Unbounded GraphQL depth" in client.get("/activities/api-hygiene?verdict=Confirmed").text
    assert "Unbounded GraphQL depth" not in client.get(f"/activities/api-hygiene?project_id={p2}").text

    # Detail page renders markdown body and escapes raw HTML/XSS
    with RunRepository() as repo:
        open_items = repo.list_generic_findings(skill_id="api-hygiene", status="open")
        fp = open_items[0].fingerprint
        top = build_top_findings(repo)
    assert any(t.url == f"/activities/api-hygiene/findings/{fp}" for t in top)

    detail = client.get(f"/activities/api-hygiene/findings/{fp}")
    assert detail.status_code == 200
    assert "Unbounded GraphQL depth" in detail.text
    assert "<script>alert(1)</script>" not in detail.text
    assert client.get("/activities/api-hygiene/findings/missing").status_code == 404


def test_builtin_deployment_readiness_uses_generic_dashboard(env):
    client = TestClient(create_app())
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/svc", "acme/svc", "github")
        _record_run(
            repo,
            env["reports_dir"],
            project_id=pid,
            skill_id="deployment-readiness",
            skill_name="Deployment Readiness",
            report_name="dr.md",
            markdown=_RUN1_REPORT,
            high=1,
            medium=1,
        )
    resp = client.get("/activities/deployment-readiness")
    assert resp.status_code == 200
    assert "Findings register" in resp.text
    assert "Unbounded GraphQL depth" in resp.text


def test_skill_added_after_app_start_appears_everywhere_live(env):
    client = TestClient(create_app())
    # Create skill AFTER create_app() has already constructed routes & Jinja globals
    _write_custom_skill(env["home"], "late-added-audit")
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/late", "acme/late", "github")
        _record_run(
            repo,
            env["reports_dir"],
            project_id=pid,
            skill_id="late-added-audit",
            skill_name="Late Added Audit",
            report_name="late.md",
            markdown=_RUN2_REPORT,
            high=1,
        )

    overview = client.get("/")
    assert overview.status_code == 200
    assert "/activities/late-added-audit" in overview.text

    proj = client.get(f"/projects/{pid}")
    assert proj.status_code == 200
    assert "/activities/late-added-audit" in proj.text

    activity = client.get("/activities/late-added-audit")
    assert activity.status_code == 200
    assert "Unbounded GraphQL depth" in activity.text


def test_custom_sast_output_routes_to_generic_dashboard_not_builtin_sast(env):
    _write_custom_skill(env["home"], "my-sast", extra="output: sast\n")
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/svc", "acme/svc", "github")
        # Record a finding on the built-in SAST skill plus a distinct finding on my-sast
        _, sast_run_id = _record_run(
            repo,
            env["reports_dir"],
            project_id=pid,
            skill_id="sast",
            skill_name="SAST",
            report_name="builtin-sast.md",
            markdown=_RUN1_REPORT,
            high=1,
            run_lifecycle=False,
        )
        repo.upsert_sast_finding(
            project_id=pid,
            fingerprint="builtin-sast-fp",
            current_ref="S1",
            title="Built-in SAST SQLi",
            severity="high",
            cwe=None,
            owasp=None,
            verdict=None,
            location_file="app.py",
            location_line=10,
            cvss_vector=None,
            cvss_score=None,
            run_id=sast_run_id,
        )
        _record_run(
            repo,
            env["reports_dir"],
            project_id=pid,
            skill_id="my-sast",
            skill_name="My Sast",
            report_name="my-sast.md",
            markdown=_RUN2_REPORT,
            high=1,
        )
    client = TestClient(create_app())
    resp = client.get("/activities/my-sast")
    assert resp.status_code == 200
    assert "Overall risk rating distribution" in resp.text
    assert "Unbounded GraphQL depth" in resp.text
    assert "Built-in SAST SQLi" not in resp.text
    assert "Top vulnerability types" not in resp.text


def test_responsible_ai_does_not_render_generic_dashboard(env):
    client = TestClient(create_app())
    resp = client.get("/activities/responsible-ai-compliance")
    assert resp.status_code == 200
    assert "Overall risk rating distribution" not in resp.text


def test_existing_database_backfills_generic_findings_once(env):
    db_path = env["db_path"]
    report1 = env["reports_dir"] / "legacy1.md"
    report2 = env["reports_dir"] / "legacy2.md"
    report1.write_text(_RUN1_REPORT, encoding="utf-8")
    report2.write_text(_RUN2_REPORT, encoding="utf-8")

    # Simulate pre-existing DB before #92 with two completed runs and no generic_findings rows
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    conn.executescript(SCHEMA_INDEXES_PATH.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO projects (identifier, display_name, kind, first_seen_at, last_run_at) VALUES (?, ?, ?, ?, ?)",
        (
            "https://github.com/acme/legacy",
            "acme/legacy",
            "github",
            "2026-10-01T00:00:00+00:00",
            "2026-10-02T00:01:00+00:00",
        ),
    )
    conn.execute(
        "INSERT INTO runs (run_uuid, project_id, skill_id, skill_name, agent_id, started_at, finished_at, "
        "status, report_path, high_count, medium_count) VALUES (?, 1, ?, ?, ?, ?, ?, 'success', ?, 1, 1)",
        (
            "run-legacy-1",
            "legacy-skill",
            "Legacy Skill",
            "claude",
            "2026-10-01T00:00:00+00:00",
            "2026-10-01T00:01:00+00:00",
            str(report1),
        ),
    )
    conn.execute(
        "INSERT INTO runs (run_uuid, project_id, skill_id, skill_name, agent_id, started_at, finished_at, "
        "status, report_path, high_count, medium_count) VALUES (?, 1, ?, ?, ?, ?, ?, 'success', ?, 1, 0)",
        (
            "run-legacy-2",
            "legacy-skill",
            "Legacy Skill",
            "claude",
            "2026-10-02T00:00:00+00:00",
            "2026-10-02T00:01:00+00:00",
            str(report2),
        ),
    )
    conn.commit()
    conn.close()

    with RunRepository() as repo:
        open_rows = repo.list_generic_findings(skill_id="legacy-skill", status="open")
        closed_rows = repo.list_generic_findings(skill_id="legacy-skill", status="closed")
        migrated = repo._conn.execute(
            "SELECT 1 FROM schema_migrations WHERE key = 'generic_findings_backfill_v1'"
        ).fetchone()
    assert migrated is not None
    assert len(open_rows) == 1
    assert len(closed_rows) == 2
