from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app
from secfoo.web.threat_modeling_dashboard import build


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return TestClient(create_app())


THREAT_MODEL_REPORT = """\
# Threat Model Report

## 1. Executive Summary

**Overall risk rating:** Medium
**Model depth:** Feature-level

## 3. Trust Boundaries & Data Flow

```mermaid
flowchart LR
  user([End user]) -->|"B1: HTTPS"| api["API"]
```

| ID | Boundary | What crosses it |
|----|----------|------------------|
| B1 | Internet -> API | HTTPS request |

## 4. Assumptions

| ID | Assumption | Validity | Note |
|----|------------|----------|------|
| X1 | Upstream gateway authenticates all requests | Falsified | found a bypass route |
| X2 | Platform isolates tenants | Holds | verified |

## 8. Threat Register

| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |
|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|
| T1 | Unauthenticated call to internal svc | Unauthenticated internal service call | Process | B1 | E | High | Gap | none |
| T2 | Model prompt injection via tool output | Unbounded tool invocation | Model/Agent | B1 | T | Medium | Mitigated | test_prompt_inj_01 |
| T3 | Missing rate limit | Unbounded tool invocation | Data Flow | B1 | S | Low | Mitigated | none |
| T4 | Risk accepted for legacy endpoint | Legacy endpoint exposure | Process | B1 | R | Medium | Accepted | none |
"""


def _seed(tmp_path, *, project_name="acme/app", report_text=THREAT_MODEL_REPORT, skill_id="threat-modeling"):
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
        prompt_path=None, stderr_excerpt=None, high_count=1, medium_count=2, low_count=1,
    )
    repo.close()
    return project_id, assessment_id, run_uuid


def test_dashboard_appears_only_on_the_threat_modeling_page(client, tmp_path):
    _seed(tmp_path, skill_id="prompt-review", report_text="# Prompt Review Report\n\n**Overall risk rating:** High\n")
    resp = client.get("/activities/prompt-review")
    assert resp.status_code == 200
    assert "Program dashboard" not in resp.text


def test_dashboard_renders_empty_state(client):
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Program dashboard" in resp.text
    assert "0%" in resp.text


def test_dashboard_renders_with_real_data(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    text = resp.text
    for marker in [
        "Program dashboard",
        "STRIDE",
        "Threat disposition",
        "Accepted threats",
        "Models needing rework",
        "Recurring threat patterns",
        "Model depth mix",
        "Threats found post-build",
        "Falsified assumptions",
        'class="stacked-bar u-mt-4"',
    ]:
        assert marker in text, f"missing: {marker}"


def test_dashboard_coverage_reflects_in_scope_vs_reviewed(client, tmp_path):
    repo = RunRepository()
    unreviewed_project = repo.upsert_project("https://github.com/acme/other", "acme/other", "github")
    repo.create_assessment(project_id=unreviewed_project, assessment_type="internal", status="ready")
    repo.close()

    _seed(tmp_path)  # one reviewed project

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "1 / 2 in-scope systems" in resp.text
    assert "50.0%" in resp.text


def test_dashboard_shows_recurring_archetype(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert "Unbounded tool invocation" in resp.text


def test_dashboard_shows_mitigated_untested_count(client, tmp_path):
    # T3 is Mitigated with Test Reference "none" -- mitigated but untested.
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert "Threats mitigated but untested" in resp.text


def test_dashboard_shows_accepted_threat(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert "Risk accepted for legacy endpoint" in resp.text
    # No matching secfoo accept record exists yet -- the owner column must
    # say so plainly rather than leaving a blank cell.
    assert "Not recorded" in resp.text


def test_dashboard_shows_falsified_assumption(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert "Upstream gateway authenticates all requests" in resp.text


def test_dashboard_shows_model_depth(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert "Feature-level" in resp.text


def test_dashboard_flags_never_modeled_project(client, tmp_path):
    repo = RunRepository()
    project_id = repo.upsert_project("https://github.com/acme/untouched", "acme/untouched", "github")
    repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    repo.close()

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Never modeled" in resp.text
    assert "acme/untouched" in resp.text


def test_dashboard_does_not_show_generic_diagrams_gallery(client, tmp_path):
    """Threat Modeling reports carry their own Trust Boundaries & Data Flow
    mermaid diagram (section 3), which would otherwise trip the generic
    per-activity 'Architecture diagrams by project' gallery -- that gallery
    is redundant here since the STRIDE matrix/needs-rework table already
    cover this ground, so it's explicitly suppressed on this page.
    """
    _seed(tmp_path)  # THREAT_MODEL_REPORT above does contain a ```mermaid block
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Architecture diagrams by project" not in resp.text
    assert 'class="mermaid"' not in resp.text


def test_dashboard_shows_post_build_finding(client, tmp_path):
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    repo.create_post_build_finding(
        project_id=project_id, title="SSRF via webhook URL", discovered_at="2026-08-01", discovered_by="Pen test Q3",
    )
    repo.close()

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "SSRF via webhook URL" in resp.text


def test_dashboard_does_not_show_boundary_change_tile(client, tmp_path):
    """The Row-1 'Models stale after a boundary change' KPI tile was
    removed per product feedback -- the underlying signal still lives in
    the Models needing rework table below, just not as a standalone tile.
    """
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Models stale after a boundary change" not in resp.text


def test_dashboard_does_not_show_generic_stat_card_grid(client, tmp_path):
    """The generic 'Projects covered / Runs / Total findings / Critical +
    High' block duplicates the specialized dashboard's own tiles -- hidden
    on this page per product feedback.
    """
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Projects covered" not in resp.text
    assert "Critical + High" not in resp.text


OTHER_PROJECT_REPORT = """\
# Threat Model Report

## 1. Executive Summary

**Overall risk rating:** Low
**Model depth:** Lightweight

## 3. Trust Boundaries & Data Flow

```mermaid
flowchart LR
  svc([Service]) -->|"B1: gRPC"| db[("DB")]
```

| ID | Boundary | What crosses it |
|----|----------|------------------|
| B1 | Service -> DB | gRPC call |

## 8. Threat Register

| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |
|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|
| T1 | Unsigned artifact pulled at deploy | Unsigned pipeline artifact | Data Store | B1 | T | High | Gap | none |
"""


def test_stride_matrix_shows_one_project_at_a_time(client, tmp_path):
    """The portfolio total stays. Each project's own matrix is chosen from
    a dropdown, so the page renders one of them, not a stack of every project.
    """
    project_a, _, _ = _seed(tmp_path, project_name="acme/app-a")
    _seed(tmp_path, project_name="acme/app-b", report_text=OTHER_PROJECT_REPORT)

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    text = resp.text
    assert "Portfolio total" in text
    assert 'name="stride_project"' in text
    assert "acme/app-a" in text and "acme/app-b" in text
    section = text[text.index("By project"):text.index("Threat disposition")]
    # app-b was seeded second, so it is the newest and the default selection.
    assert section.count("<table") == 1
    assert "1 threat" in section
    assert "4 threats" not in section

    chosen = client.get(f"/activities/threat-modeling?stride_project={project_a}")
    chosen_section = chosen.text[chosen.text.index("By project"):chosen.text.index("Threat disposition")]
    assert chosen_section.count("<table") == 1
    assert "4 threats" in chosen_section
    assert "1 threat" not in chosen_section


def test_stride_portfolio_total_sums_both_projects(client, tmp_path):
    """acme/app-a's T1 (Process/E) and acme/app-b's T1 (Data Store/T) are
    disjoint cells, so the portfolio total's Data Store/T cell must be 1
    (from app-b alone) -- verifies the aggregate is a real sum, not a
    relabeled per-project table.
    """
    _seed(tmp_path, project_name="acme/app-a")
    _seed(tmp_path, project_name="acme/app-b", report_text=OTHER_PROJECT_REPORT)

    from secfoo.storage.repository import RunRepository as _Repo
    from secfoo.web import threat_modeling_dashboard as tm

    repo = _Repo()
    dash = tm.build(repo)
    repo.close()

    aggregate = {row["asset_class"]: row["cells"] for row in dash.stride_aggregate}
    assert aggregate["Data Store"]["T"] == 1
    assert aggregate["Process"]["E"] == 1


def test_dashboard_reconciles_accepted_threat_with_recorded_owner(client, tmp_path):
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    repo.create_threat_acceptance(
        project_id=project_id, threat_ref="T4", title="Legacy endpoint risk (internal title)",
        justification="Decommissioned next quarter", accepted_by="Jane Doe",
    )
    repo.close()

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    # Matched by (project, threat ID) -- shows the report's own threat text
    # plus the real owner, not two disjoint entries.
    assert "Risk accepted for legacy endpoint" in resp.text
    assert "Jane Doe" in resp.text
    assert "Not recorded" not in resp.text


def test_dashboard_shows_a_recorded_acceptance_with_no_matching_report_row(client, tmp_path):
    """A recorded acceptance for a threat ID the latest report no longer
    shows as Accepted (older run, or the model changed its mind) must still
    be visible -- it's a real human decision, not something to silently
    drop once report text moves on.
    """
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    repo.create_threat_acceptance(
        project_id=project_id, threat_ref="T99", title="Old acceptance, no longer in report",
        justification="j", accepted_by="Jane Doe",
    )
    repo.close()

    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "Old acceptance, no longer in report" in resp.text
    assert "Jane Doe" in resp.text


def test_falsified_assumptions_card_keeps_eight_and_links_to_the_rest(client, tmp_path):
    rows = "\n".join(
        f"| X{i} | Assumption number {i} is false | Falsified | note |" for i in range(1, 13)
    )
    report = THREAT_MODEL_REPORT.replace(
        "| X1 | Upstream gateway authenticates all requests | Falsified | found a bypass route |\n"
        "| X2 | Platform isolates tenants | Holds | verified |",
        rows,
    )
    _seed(tmp_path, report_text=report)

    page = client.get("/activities/threat-modeling").text
    card = page[page.index(">Falsified assumptions</h4>"):page.index('id="by-project"')]
    assert "Assumption number 1 is false" in card
    assert "Assumption number 8 is false" in card
    assert "Assumption number 9 is false" not in card
    assert "View all 12" in card

    full = client.get("/activities/threat-modeling/assumptions")
    assert full.status_code == 200
    assert "Assumption number 1 is false" in full.text
    assert "Assumption number 10 is false" in full.text
    assert "Assumption number 12 is false" not in full.text
    assert "Showing 1&ndash;10 of 12" in full.text
    assert 'href="/activities/threat-modeling/assumptions?page=2"' in full.text

    second = client.get("/activities/threat-modeling/assumptions?page=2")
    assert "Assumption number 11 is false" in second.text
    assert "Assumption number 12 is false" in second.text
    assert "Showing 11&ndash;12 of 12" in second.text


def test_post_build_card_keeps_eight_and_links_to_the_rest(client, tmp_path):
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    for day in range(1, 11):
        repo.create_post_build_finding(
            project_id=project_id, title=f"Miss {day}", discovered_at=f"2026-01-{day:02d}",
        )
    repo.close()

    page = client.get("/activities/threat-modeling").text
    card = page[page.index(">Threats found post-build</h4>"):page.index(">Falsified assumptions</h4>")]
    assert "Miss 10" in card and "Miss 3" in card
    assert "Miss 2" not in card
    assert "View all 10" in card

    full = client.get("/activities/threat-modeling/post-build")
    assert full.status_code == 200
    assert "Miss 1" in full.text and "Miss 10" in full.text


def test_accepted_threats_card_keeps_five_recent_and_links_to_the_rest(client, tmp_path):
    """The card shows the five newest acceptances. Older ones stay off the
    dashboard and are reachable from View all."""
    project_id, _, _ = _seed(tmp_path)
    repo = RunRepository()
    for day in range(1, 8):
        repo.create_threat_acceptance(
            project_id=project_id,
            threat_ref=f"T{100 + day}",
            title=f"Accepted threat {day}",
            justification="j",
            accepted_by="Jane Doe",
        )
        repo._conn.execute(
            "UPDATE threat_acceptances SET created_at = ? WHERE threat_ref = ?",
            (f"2026-01-{day:02d}T00:00:00+00:00", f"T{100 + day}"),
        )
    repo._conn.commit()
    repo.close()

    page = client.get("/activities/threat-modeling").text
    card = page[page.index(">Accepted threats</h4>"):page.index('heading-with-info">Models needing rework')]
    # The seeded report's T4 is newer than the January sign-offs, so it
    # leads the preview. The oldest recorded titles stay off the card.
    assert "Risk accepted for legacy endpoint" in card
    assert "Accepted threat 7" in card
    assert "Accepted threat 4" in card
    assert "Accepted threat 3" not in card
    assert "View all 8" in card

    full = client.get("/activities/threat-modeling/accepted")
    assert full.status_code == 200
    assert "Accepted threat 1" in full.text
    assert "Accepted threat 7" in full.text
    assert "Risk accepted for legacy endpoint" in full.text


def test_dashboard_shows_accept_cli_hint(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/threat-modeling")
    assert resp.status_code == 200
    assert "secfoo accept create" in resp.text


def test_a_failed_rerun_does_not_clear_past_due(client, tmp_path):
    project_id, assessment_id, run_uuid = _seed(tmp_path)
    repo = RunRepository()
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    repo.connection.execute("UPDATE runs SET started_at = ?, finished_at = ? WHERE run_uuid = ?", (old, old, run_uuid))
    repo.connection.commit()
    assert build(repo).open_threats_past_due == 1

    failed = repo.create_run(
        project_id=project_id, skill_id="threat-modeling", skill_name="threat-modeling",
        agent_id="claude", confluence_urls=[], assessment_id=assessment_id,
    )
    repo.complete_run(
        failed, status="failed", exit_code=1, duration_seconds=1.0, report_path=None,
        prompt_path=None, stderr_excerpt="boom",
    )

    assert build(repo).open_threats_past_due == 1
    repo.close()
