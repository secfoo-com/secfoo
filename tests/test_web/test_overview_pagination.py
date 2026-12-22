from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.models import CostRow
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app
from secfoo.web.routes import overview as overview_route
from secfoo.web.routes.overview import _cap_cost_rows
from secfoo.web.templating import ordered_skills


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return TestClient(create_app())


def test_cap_cost_rows_unchanged_and_folds_tail():
    ten = [
        CostRow(
            label=f"agent-{i}",
            runs=1,
            input_tokens=10,
            output_tokens=5,
            cost_usd=float(i),
            unpriced_runs=0,
        )
        for i in range(10)
    ]
    assert _cap_cost_rows(ten) == ten

    twelve = [
        *ten,
        CostRow(
            label="agent-10",
            runs=2,
            input_tokens=100,
            output_tokens=50,
            cost_usd=0.25,
            unpriced_runs=1,
        ),
        CostRow(
            label="agent-11",
            runs=3,
            input_tokens=None,
            output_tokens=None,
            cost_usd=None,
            unpriced_runs=3,
        ),
    ]
    capped = _cap_cost_rows(twelve)
    assert len(capped) == 10
    assert capped[:9] == twelve[:9]
    other = capped[9]
    assert other.is_other is True
    assert other.label == "Other (3)"
    assert other.runs == 6
    assert other.input_tokens == 110
    assert other.output_tokens == 55
    assert other.cost_usd == 9.25
    assert other.unpriced_runs == 4


def test_cap_cost_rows_preserves_none_for_unpriced_tail():
    rows = [
        CostRow(
            label=f"m-{i}",
            runs=1,
            input_tokens=None,
            output_tokens=None,
            cost_usd=None,
            unpriced_runs=1,
        )
        for i in range(12)
    ]
    capped = _cap_cost_rows(rows)
    other = capped[-1]
    assert other.label == "Other (3)"
    assert other.input_tokens is None
    assert other.output_tokens is None
    assert other.cost_usd is None
    assert other.unpriced_runs == 3


def test_overview_removes_scroll_boxes_and_caps_widgets(client):
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/app", "acme/app", "github")
        first_run_id = None
        for i in range(12):
            ruuid = repo.create_run(
                project_id=pid,
                skill_id="sast",
                skill_name="SAST",
                agent_id=f"agent-{i:02d}",
                confluence_urls=[],
                model=f"model-{i:02d}",
            )
            repo.complete_run(
                ruuid,
                status="success",
                exit_code=0,
                duration_seconds=float(i),
                report_path=None,
                prompt_path=None,
                stderr_excerpt=None,
                input_tokens=100,
                output_tokens=50,
                cost_usd=1.0,
            )
            if first_run_id is None:
                first_run_id = repo.get_run(ruuid).id
        for i in range(13):
            repo.upsert_sast_finding(
                project_id=pid,
                fingerprint=f"fp-{i}",
                run_id=first_run_id,
                current_ref=f"S-{i}",
                title=f"Critical finding {i}",
                severity="Critical",
                cwe="CWE-79",
                owasp="A03",
                verdict="Confirmed",
                location_file="app.py",
                location_line=str(i + 1),
                cvss_vector="",
                cvss_score=9.8,
                description="d",
                recommendation="r",
            )
        for i in range(12):
            repo.create_assessment(
                project_id=pid,
                assessment_type="internal",
                application_id=f"APP-{i}",
                sar_number=f"SAR-{i}",
                status="in_progress",
            )

    html = client.get("/").text
    assert "data-scroll-rows" not in html
    assert "widget-scroll" not in html
    assert "Showing 10 of 13" in html
    assert 'href="/top-findings"' in html
    assert "Showing 10 of 12" in html
    assert 'href="/runs"' in html
    assert 'href="/assessments"' in html
    # KPI reflects all 12 runs ($12.00) even though rows are capped to 9 + Other (3).
    assert "$12.00" in html
    assert "Other (3)" in html
    other_row = re.search(r"<tr>\s*<td>Other \(3\)</td>.*?</tr>", html, re.DOTALL)
    assert other_row is not None
    assert "Metered" not in other_row.group(0)
    assert "Subscription" not in other_row.group(0)

    # Top findings page paginates cleanly and clamps out-of-range page params.
    tf1 = client.get("/top-findings")
    assert tf1.status_code == 200
    assert "Showing 1&ndash;10 of 13" in tf1.text
    tf2 = client.get("/top-findings?page=99")
    assert tf2.status_code == 200
    assert "Showing 11&ndash;13 of 13" in tf2.text

    # Runs list page paginates cleanly and clamps invalid page params.
    r1 = client.get("/runs?page=bad")
    assert r1.status_code == 200
    assert "Showing 1&ndash;10 of 12" in r1.text
    r2 = client.get("/runs?page=2")
    assert r2.status_code == 200
    assert "Showing 11&ndash;12 of 12" in r2.text


def test_overview_coverage_and_agents_pagers_preserve_query_params(client, monkeypatch):
    fake_agents = [
        {"id": f"ag-{i:02d}", "label": f"Agent {i:02d}", "available": True, "last_status": "success"}
        for i in range(12)
    ]
    monkeypatch.setattr(overview_route, "agent_health", lambda _stats: fake_agents)

    resp = client.get("/?spend=model&coverage_page=2&agents_page=2")
    assert resp.status_code == 200
    html = resp.text
    assert "spend=model" in html
    assert "agents_page=2" in html
    assert "coverage_page=2" in html
    assert "Agent 10" in html
    assert "Agent 00" not in html
    if len(ordered_skills()) > 10:
        assert "coverage_page=1" in html
    assert "agents_page=1" in html
    assert 'id="activity-coverage"' in html
    assert 'id="agents"' in html
    assert "spend=model" in html.split('aria-label="Group AI spend"')[1].split("</nav>")[0]


def test_top_findings_and_runs_empty_states(client):
    tf = client.get("/top-findings")
    assert tf.status_code == 200
    assert "No Critical/High findings across any activity right now." in tf.text

    runs = client.get("/runs")
    assert runs.status_code == 200
    assert "No runs yet." in runs.text
