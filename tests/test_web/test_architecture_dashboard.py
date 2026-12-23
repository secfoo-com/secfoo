from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app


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


def test_most_deviated_standards_shows_five_and_links_to_a_paginated_list(client, tmp_path):
    """The card keeps the top five. The page behind the click paginates the
    full ranking at ten per page."""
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
    assert "View all 18" in card

    p1 = client.get("/activities/security-architecture-review/standards")
    assert p1.status_code == 200
    assert "STD 01" in p1.text and "STD 10" in p1.text
    assert "STD 11" not in p1.text
    assert "Showing 1&ndash;10 of 18" in p1.text

    p2 = client.get("/activities/security-architecture-review/standards?page=2")
    assert p2.status_code == 200
    assert "STD 11" in p2.text and "STD 18" in p2.text
    assert "STD 10" not in p2.text
    assert "Showing 11&ndash;18 of 18" in p2.text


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
