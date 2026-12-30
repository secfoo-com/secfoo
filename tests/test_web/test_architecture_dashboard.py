from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app
from secfoo.web.architecture_dashboard import build


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return TestClient(create_app())


ARCHITECTURE_REPORT = """\
# Security Architecture Review Report

## 3. Data Flow Diagram

```mermaid
flowchart LR
  user([End user]) -->|"B1: HTTPS"| api["API"]
```

## 8. CCM Domain Conformance

| Domain | Code | Conformance | Evidence |
|---|---|---|---|
| Audit & Assurance | A&A | Partial | some logs |
| Application & Interface Security | AIS | Conformant | validated |
| Human Resources Security | HRS | Not Assessed (process-assured) | external |

## 9. Findings Register

| ID | Finding | Severity | Category | Standard | Verdict |
|----|---------|----------|----------|----------|---------|
| A1 | Hardcoded key | High | Secrets Management | ISO 27001 A.10 | Confirmed |
| A2 | Missing rate limit | Medium | Authorization | N/A | Conditional |

## 12. Design Verdict & Remediation Roadmap

**Design verdict:** Sound with conditions
"""


def _seed(tmp_path, *, project_name="acme/app", report_text=ARCHITECTURE_REPORT, skill_id="security-architecture-review"):
    repo = RunRepository()
    project_id = repo.upsert_project(f"https://github.com/{project_name}", project_name, "github")
    assessment_id = repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id=skill_id, skill_name=skill_id,
        agent_id="claude", confluence_urls=[], assessment_id=assessment_id,
    )
    report_path = tmp_path / f"{run_uuid}.md"
    report_path.write_text(report_text)
    repo.complete_run(
        run_uuid, status="success", exit_code=0, duration_seconds=1.0, report_path=str(report_path),
        prompt_path=None, stderr_excerpt=None, high_count=1, medium_count=1,
    )
    repo.close()
    return project_id, assessment_id, run_uuid


def test_dashboard_appears_only_on_the_architecture_review_page(client, tmp_path):
    _seed(tmp_path, skill_id="prompt-review", report_text="# Prompt Review Report\n\n**Overall risk rating:** High\n")
    resp = client.get("/activities/prompt-review")
    assert resp.status_code == 200
    assert "Program dashboard" not in resp.text


def test_dashboard_renders_empty_state(client):
    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "Program dashboard" in resp.text
    assert "0%" in resp.text


def test_dashboard_hides_generic_stat_card_grid(client, tmp_path):
    """The generic 'Projects covered / Runs / Total findings / Critical +
    High / Trust boundaries identified' block duplicates this program
    dashboard's own tiles -- hidden on this page per product feedback,
    same as it already is on the Threat Modeling activity page.
    """
    _seed(tmp_path)
    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "Projects covered" not in resp.text
    assert "Trust boundaries identified" not in resp.text


def test_dashboard_hides_generic_findings_by_severity_card(client, tmp_path):
    """The generic 'Findings by severity' bar duplicates the program
    dashboard's own Risk disposition breakdown -- hidden on this page per
    product feedback. Other activities without a specialized dashboard
    (e.g. Prompt Review) must still show it.
    """
    _seed(tmp_path)
    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "Findings by severity" not in resp.text

    resp = client.get("/activities/prompt-review")
    assert resp.status_code == 200
    assert "Findings by severity" in resp.text


def test_dashboard_renders_with_real_data(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    text = resp.text
    for marker in [
        "Program dashboard",
        "CCM domain conformance",
        "Risk disposition",
        "Exception aging",
        "Unreviewed",
        "Top recurring root causes",
        "Gate decision mix",
        "Most-deviated standards",
        "Uncovered CCM domains",
        'class="donut"',
        'class="stacked-bar u-mt-4"',
        'class="conformance-bar"',
    ]:
        assert marker in text, f"missing: {marker}"


def test_dashboard_coverage_reflects_in_scope_vs_reviewed(client, tmp_path):
    # In scope (has an assessment) but never reviewed with this skill.
    repo = RunRepository()
    unreviewed_project = repo.upsert_project("https://github.com/acme/other", "acme/other", "github")
    repo.create_assessment(project_id=unreviewed_project, assessment_type="internal", status="ready")
    repo.close()

    _seed(tmp_path)  # one reviewed project

    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "1 / 2 in-scope systems" in resp.text
    assert "50.0%" in resp.text


def test_dashboard_shows_standard_from_findings_register(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/security-architecture-review")
    assert "ISO 27001 A.10" in resp.text


def test_most_deviated_standards_shows_five_and_links_to_paginated_list(client, tmp_path):
    """The card keeps the top five. The page behind the click paginates at
    10 per page."""
    rows = []
    row_id = 1
    for n in range(1, 19):
        for _ in range(19 - n):
            rows.append(
                f"| A{row_id} | Finding | High | Secrets Management | STD {n:02d} | Confirmed |"
            )
            row_id += 1
    rows = "\n".join(rows)
    report = ARCHITECTURE_REPORT.replace(
        "| A1 | Hardcoded key | High | Secrets Management | ISO 27001 A.10 | Confirmed |\n"
        "| A2 | Missing rate limit | Medium | Authorization | N/A | Conditional |",
        rows,
    )
    _seed(tmp_path, report_text=report)

    page = client.get("/activities/security-architecture-review").text
    card = page[page.index(">Most-deviated standards</h4>"):page.index(">Uncovered CCM domains</h4>")]
    assert "STD 01" in card and "STD 05" in card
    assert "STD 06" not in card
    assert "Showing 5 of 18" in card
    assert "View all" in card

    page1 = client.get("/activities/security-architecture-review/standards")
    assert page1.status_code == 200
    assert "STD 10" in page1.text
    assert "STD 11" not in page1.text
    assert "Showing 1&ndash;10 of 18" in page1.text

    page2 = client.get("/activities/security-architecture-review/standards?page=2")
    assert page2.status_code == 200
    assert "STD 11" in page2.text
    assert "STD 18" in page2.text
    assert "STD 10" not in page2.text
    assert "Showing 11&ndash;18 of 18" in page2.text


def test_dashboard_shows_exceptions_past_expiry(client, tmp_path):
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    repo.create_exception(
        project_id=project_id, title="Expired waiver", justification="j", granted_by="g", expires_at="2020-01-01",
    )
    repo.close()

    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "Exceptions past expiry" in resp.text
    # The stat-card value of 1 must appear with the error-colored styling.
    assert "u-color-error" in resp.text


def test_dashboard_flags_never_reviewed_project(client, tmp_path):
    repo = RunRepository()
    project_id = repo.upsert_project("https://github.com/acme/untouched", "acme/untouched", "github")
    repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    repo.close()

    resp = client.get("/activities/security-architecture-review")
    assert resp.status_code == 200
    assert "Never reviewed" in resp.text
    assert "acme/untouched" in resp.text


def test_dashboard_gate_mix_reflects_design_verdict(client, tmp_path):
    _seed(tmp_path)  # "Sound with conditions"
    resp = client.get("/activities/security-architecture-review")
    assert "With conditions (1)" in resp.text
    assert "Approve (0)" in resp.text
    assert "Reject (0)" in resp.text


def test_dashboard_diagram_section_still_present_alongside_new_dashboard(client, tmp_path):
    """The new program dashboard is additive -- the existing diagram
    viewer from the earlier feature must still render on the same page.
    """
    _seed(tmp_path)
    resp = client.get("/activities/security-architecture-review")
    assert "Architecture diagram" in resp.text
    assert 'class="mermaid"' in resp.text


def test_ccm_domains_root_causes_uncovered_and_by_project_pagination(client, tmp_path):
    causes = "\n".join(
        f"| A{i} | Finding {i} | Medium | Cause {i:02d} | N/A | Confirmed |"
        for i in range(1, 13)
    )
    report = ARCHITECTURE_REPORT.replace(
        "| A1 | Hardcoded key | High | Secrets Management | ISO 27001 A.10 | Confirmed |\n"
        "| A2 | Missing rate limit | Medium | Authorization | N/A | Conditional |",
        causes,
    )
    for idx in range(1, 13):
        _seed(tmp_path, project_name=f"acme/proj-{idx:02d}", report_text=report)

    page1 = client.get("/activities/security-architecture-review").text
    assert "data-scroll-rows" not in page1
    assert "Showing 1&ndash;10 of 17" in page1
    assert "ccm_page=2#ccm-domains" in page1
    assert "Showing 10 of 12" in page1
    assert "/activities/security-architecture-review/root-causes" in page1
    assert "/activities/security-architecture-review/uncovered-domains" in page1
    assert "/activities/security-architecture-review/projects" in page1

    page2 = client.get("/activities/security-architecture-review?ccm_page=2").text
    assert "Showing 11&ndash;17 of 17" in page2

    rc_p2 = client.get("/activities/security-architecture-review/root-causes?page=2")
    assert rc_p2.status_code == 200
    assert "Showing 11&ndash;12 of 12" in rc_p2.text

    uc_p2 = client.get("/activities/security-architecture-review/uncovered-domains?page=2")
    assert uc_p2.status_code == 200
    assert "Showing 11&ndash;" in uc_p2.text

    proj_p2 = client.get("/activities/security-architecture-review/projects?page=2")
    assert proj_p2.status_code == 200
    assert "Showing 11&ndash;12 of 12" in proj_p2.text


def test_diagram_pagination_keeps_selected_project_visible(client, tmp_path):
    for idx in range(1, 23):
        _seed(tmp_path, project_name=f"acme/diag-{idx:02d}")

    page2 = client.get("/activities/security-architecture-review?diagram_page=2").text
    assert "diagram_page=1#architecture-diagram" in page2
    select_match = re.search(r'<select[^>]*name="diagram_project"[^>]*>(.*?)</select>', page2, re.DOTALL)
    assert select_match is not None
    select_html = select_match.group(1)
    all_opts = re.findall(r"<option[^>]*>(.*?)</option>", select_html, re.DOTALL)
    assert len(all_opts) == 10
    assert "acme/diag-12" in select_html
    assert "acme/diag-04" in select_html
    selected_opts = re.findall(r"<option[^>]*\bselected\b[^>]*>(.*?)</option>", select_html, re.DOTALL)
    assert len(selected_opts) == 1
    assert selected_opts[0].strip() == "acme/diag-22"
    # The active diagram card matches the selected option.
    eyebrow = re.search(r'<span class="card__eyebrow">(.*?)</span>', page2)
    assert eyebrow is not None
    assert selected_opts[0].strip() == eyebrow.group(1).strip()


def test_a_failed_rerun_does_not_clear_past_due(client, tmp_path):
    project_id, assessment_id, run_uuid = _seed(tmp_path)
    repo = RunRepository()
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    repo.connection.execute("UPDATE runs SET started_at = ?, finished_at = ? WHERE run_uuid = ?", (old, old, run_uuid))
    repo.connection.commit()
    assert build(repo).open_findings_past_due == 1

    failed = repo.create_run(
        project_id=project_id, skill_id="security-architecture-review", skill_name="security-architecture-review",
        agent_id="claude", confluence_urls=[], assessment_id=assessment_id,
    )
    repo.complete_run(
        failed, status="failed", exit_code=1, duration_seconds=1.0, report_path=None,
        prompt_path=None, stderr_excerpt="boom",
    )

    assert build(repo).open_findings_past_due == 1
    repo.close()
