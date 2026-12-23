from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return TestClient(create_app())


def _seed_project(tmp_path, *, skill_id: str, project_name: str, report_text: str, started_at: str) -> int:
    repo = RunRepository()
    project_id = repo.upsert_project(f"https://github.com/{project_name}", project_name, "github")
    assessment_id = repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    run_uuid = repo.create_run(
        project_id=project_id,
        skill_id=skill_id,
        skill_name=skill_id,
        agent_id="claude",
        confluence_urls=[],
        assessment_id=assessment_id,
    )
    report_path = tmp_path / f"{run_uuid}.md"
    report_path.write_text(report_text, encoding="utf-8")
    repo.complete_run(
        run_uuid,
        status="success",
        exit_code=0,
        duration_seconds=1.0,
        report_path=str(report_path),
        prompt_path=None,
        stderr_excerpt=None,
        high_count=1,
    )
    repo._conn.execute("UPDATE runs SET started_at = ? WHERE run_uuid = ?", (started_at, run_uuid))
    repo._conn.execute("UPDATE projects SET last_run_at = ? WHERE id = ?", (started_at, project_id))
    repo._conn.commit()
    repo.close()
    return project_id


def test_architecture_ccm_root_causes_and_uncovered_domains_paginate(client, tmp_path):
    cause_rows = "\n".join(
        f"| R{i} | Cause {i:02d} | High | Root Cause {i:02d} | STD {i:02d} | Confirmed |"
        for i in range(1, 14)
    )
    report = (
        "# Security Architecture Review Report\n\n"
        "## 8. CCM Domain Conformance\n\n"
        "| Domain | Code | Conformance | Evidence |\n"
        "|---|---|---|---|\n"
        "| Audit & Assurance | A&A | Partial | logs |\n\n"
        "## 9. Findings Register\n\n"
        "| ID | Finding | Severity | Category | Standard | Verdict |\n"
        "|---|---|---|---|---|---|\n"
        f"{cause_rows}\n\n"
        "## 12. Design Verdict & Remediation Roadmap\n\n"
        "**Design verdict:** Sound with conditions\n"
    )
    _seed_project(
        tmp_path,
        skill_id="security-architecture-review",
        project_name="acme/arch-main",
        report_text=report,
        started_at="2026-12-01T10:00:00+00:00",
    )

    p1 = client.get("/activities/security-architecture-review")
    assert p1.status_code == 200
    assert "data-scroll-rows" not in p1.text
    assert "widget-scroll" not in p1.text
    assert "ccm_page=2#ccm-conformance" in p1.text
    assert p1.text.count('class="conformance-bar"') == 10
    assert "View all root causes" in p1.text
    assert "View all uncovered domains" in p1.text

    p2 = client.get("/activities/security-architecture-review?ccm_page=2")
    assert p2.status_code == 200
    assert p2.text.count('class="conformance-bar"') == 7
    assert "Showing 11&ndash;17 of 17" in p2.text

    rc1 = client.get("/activities/security-architecture-review/root-causes")
    assert rc1.status_code == 200
    assert "data-scroll-rows" not in rc1.text
    assert rc1.text.count('class="severity-bar"') == 10
    rc2 = client.get("/activities/security-architecture-review/root-causes?page=2")
    assert rc2.status_code == 200
    assert rc2.text.count('class="severity-bar"') == 3

    ud1 = client.get("/activities/security-architecture-review/uncovered-domains")
    assert ud1.status_code == 200
    assert "data-scroll-rows" not in ud1.text
    assert "Showing 1&ndash;10 of 16" in ud1.text
    ud2 = client.get("/activities/security-architecture-review/uncovered-domains?page=2")
    assert ud2.status_code == 200
    assert "Showing 11&ndash;16 of 16" in ud2.text


def test_shared_activity_by_project_and_diagram_selector_paginate(client, tmp_path):
    project_ids = []
    for i in range(1, 13):
        report = (
            f"# Prompt Review Report\n\n"
            f"## 3. Data Flow Diagram\n\n"
            f"```mermaid\nflowchart LR\n  u([User]) --> s{i}[\"Svc {i:02d}\"]\n```\n\n"
            f"**Overall risk rating:** High\n"
        )
        pid = _seed_project(
            tmp_path,
            skill_id="prompt-review",
            project_name=f"acme/svc-{i:02d}",
            report_text=report,
            started_at=f"2026-12-{i:02d}T10:00:00+00:00",
        )
        project_ids.append(pid)

    page1 = client.get("/activities/prompt-review")
    assert page1.status_code == 200
    assert "data-scroll-rows" not in page1.text
    assert "widget-scroll" not in page1.text
    assert "diagram_page=2#architecture-diagram" in page1.text
    select_start = page1.text.index('name="diagram_project"')
    select_p1 = page1.text[select_start:page1.text.index("</select>", select_start)]
    assert len(re.findall(r"<option\b", select_p1)) == 10
    assert "Showing 10 of 12" in page1.text
    assert "/activities/prompt-review/projects" in page1.text

    # Selecting a project on page 2 lands on page 2 automatically so the option stays visible.
    oldest_id = project_ids[0]
    selected_p2 = client.get(f"/activities/prompt-review?diagram_project={oldest_id}")
    assert selected_p2.status_code == 200
    assert "Svc 01" in selected_p2.text
    p2_start = selected_p2.text.index('name="diagram_project"')
    select_p2 = selected_p2.text[p2_start:selected_p2.text.index("</select>", p2_start)]
    assert len(re.findall(r"<option\b", select_p2)) == 2
    assert f'value="{oldest_id}" selected' in select_p2

    proj_p2 = client.get("/activities/prompt-review/projects?page=2")
    assert proj_p2.status_code == 200
    assert "data-scroll-rows" not in proj_p2.text
    assert re.findall(r"acme/svc-(\d\d)", proj_p2.text) == ["02", "01"]
