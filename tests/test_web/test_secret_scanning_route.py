from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app

REPORT = """\
# Secret Scanning Report

## 1. Executive Summary
Test summary. **Overall risk rating:** High

## 3. Findings Register
| ID | Secret type | Location | Source | Validity | Severity |
|----|-------------|----------|--------|----------|----------|
| S1 | AWS access key | `deploy/ci.yml:14` | config | Looks live | High |

## 4. Detailed Findings

### [HIGH] S1: AWS access key in deploy/ci.yml
- **Type:** AWS access key, **Source:** config, **Validity:** Looks live
- **Location:** `deploy/ci.yml:14`
- **Evidence:** AKIAJ4F2...
- **Exposure:** Full production AWS account access.
- **Remediation:** Rotate the key immediately, then move it to a secret manager.
"""


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return TestClient(create_app())


def _seed(tmp_path, *, project_name="acme/app", report_text=REPORT):
    repo = RunRepository()
    project_id = repo.upsert_project(f"https://github.com/{project_name}", project_name, "github")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id="secret-scanning", skill_name="Secret Scanning",
        agent_id="claude", confluence_urls=[],
    )
    report_path = tmp_path / f"{run_uuid}.md"
    report_path.write_text(report_text)
    repo.complete_run(
        run_uuid, status="success", exit_code=0, duration_seconds=1.0, report_path=str(report_path),
        prompt_path=None, stderr_excerpt=None, high_count=1,
    )
    repo.close()
    return project_id, run_uuid


def test_secret_scanning_dashboard_renders_empty_state(client):
    resp = client.get("/activities/secret-scanning")
    assert resp.status_code == 200
    assert "Program dashboard" in resp.text
    assert "Secrets found" in resp.text


def test_secret_scanning_dashboard_renders_with_real_data(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/secret-scanning")
    assert resp.status_code == 200
    text = resp.text
    for marker in [
        "Program dashboard",
        "Top findings",
        "AWS access key",
        "deploy/ci.yml:14",
        "Looks live",
        'href="/activities/secret-scanning/findings"',
        'class="donut"',
    ]:
        assert marker in text, f"missing: {marker}"


def test_secret_scanning_dashboard_does_not_show_generic_stat_card_grid_or_severity_bar(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/secret-scanning")
    assert resp.status_code == 200
    assert "Projects covered" not in resp.text
    assert "Findings by severity" not in resp.text


def test_secret_scanning_findings_list_renders_empty_state(client):
    resp = client.get("/activities/secret-scanning/findings")
    assert resp.status_code == 200
    assert "All findings" in resp.text


def test_secret_scanning_findings_list_shows_findings(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/secret-scanning/findings")
    assert resp.status_code == 200
    assert "AWS access key" in resp.text
    assert "acme/app" in resp.text


def test_secret_scanning_findings_list_filters_by_project(client, tmp_path):
    other_report = REPORT.replace("AWS access key", "GitHub token").replace("S1 |", "S1 |").replace(
        "deploy/ci.yml:14", "scripts/deploy.sh:3"
    )
    project_a, _ = _seed(tmp_path, project_name="acme/app-a")
    _, _ = _seed(tmp_path, project_name="acme/app-b", report_text=other_report)

    resp_all = client.get("/activities/secret-scanning/findings")
    assert "AWS access key" in resp_all.text
    assert "GitHub token" in resp_all.text

    resp_a = client.get(f"/activities/secret-scanning/findings?project_id={project_a}")
    assert "AWS access key" in resp_a.text
    assert "GitHub token" not in resp_a.text


def test_secret_scanning_finding_detail_renders_for_a_real_finding(client, tmp_path):
    _seed(tmp_path)
    dashboard_resp = client.get("/activities/secret-scanning")
    match = re.search(r"/activities/secret-scanning/findings/([0-9a-f]+)", dashboard_resp.text)
    assert match, dashboard_resp.text
    key = match.group(1)

    resp = client.get(f"/activities/secret-scanning/findings/{key}")
    assert resp.status_code == 200
    assert "AWS access key" in resp.text
    assert "AKIAJ4F2..." in resp.text
    assert "Rotate the key immediately" in resp.text
    assert "acme/app" in resp.text
    assert 'href="/activities/secret-scanning/findings"' in resp.text


def test_secret_scanning_finding_detail_404s_for_unknown_key(client, tmp_path):
    resp = client.get("/activities/secret-scanning/findings/deadbeefdeadbeef")
    assert resp.status_code == 404


def test_secret_scanning_findings_list_filters_by_severity(client, tmp_path):
    _seed(tmp_path)  # one High finding

    resp = client.get("/activities/secret-scanning/findings?severity=high")
    assert "AWS access key" in resp.text

    resp = client.get("/activities/secret-scanning/findings?severity=low")
    assert "AWS access key" not in resp.text
    assert "match these filters" in resp.text
    assert "Clear filters" in resp.text


def test_secret_scanning_findings_list_accepts_the_all_projects_option(client, tmp_path):
    _seed(tmp_path)
    resp = client.get("/activities/secret-scanning/findings?project_id=&severity=")
    assert resp.status_code == 200
    assert "AWS access key" in resp.text


def _multi_row_report(rows: list[tuple[str, str, str]]) -> str:
    table = "".join(
        f"| {fid} | {secret_type} | `file_{fid}.yml:1` | config | Looks live | {sev} |\n"
        for fid, secret_type, sev in rows
    )
    return f"""\
# Secret Scanning Report

## 1. Executive Summary
Test summary. **Overall risk rating:** High

## 3. Findings Register
| ID | Secret type | Location | Source | Validity | Severity |
|----|-------------|----------|--------|----------|----------|
{table}
"""


def test_secret_scanning_dashboard_caps_top_findings_at_ten_with_view_all(client, tmp_path):
    rows = [(f"S{i:02d}", f"Secret {i:02d}", "High" if i <= 6 else "Medium") for i in range(1, 15)]
    _seed(tmp_path, report_text=_multi_row_report(rows))

    resp = client.get("/activities/secret-scanning")
    assert resp.status_code == 200
    html = resp.text
    top_section = html[html.index("Top findings"):html.index('id="by-project"')]
    assert top_section.count('class="run-row"') == 10
    assert "(14)" in top_section
    assert "Showing 10 of 14" in top_section
    assert 'href="/activities/secret-scanning/findings"' in top_section


def test_secret_scanning_dashboard_paginates_by_project_in_place(client, tmp_path):
    for i in range(13):
        _, run_uuid = _seed(tmp_path, project_name=f"acme/proj-{i:02d}")
        repo = RunRepository()
        # Give several projects identical timestamps to verify deterministic id tiebreaking.
        repo._conn.execute(
            "UPDATE runs SET started_at = ? WHERE run_uuid = ?",
            ("2026-12-01T12:00:00+00:00" if i < 6 else f"2026-12-02T12:{i:02d}:00+00:00", run_uuid),
        )
        repo._conn.commit()
        repo.close()

    p1 = client.get("/activities/secret-scanning")
    assert p1.status_code == 200
    assert "data-scroll-rows" not in p1.text
    by_proj_1 = p1.text[p1.text.index('id="by-project"'):]
    assert "(13)" in by_proj_1
    assert by_proj_1.count('class="run-row"') == 10
    assert "Showing 1&ndash;10 of 13" in by_proj_1
    assert "projects_page=2#by-project" in by_proj_1
    names_1 = set(re.findall(r"acme/proj-\d{2}", by_proj_1))
    assert len(names_1) == 10

    p2 = client.get("/activities/secret-scanning?projects_page=2")
    assert p2.status_code == 200
    by_proj_2 = p2.text[p2.text.index('id="by-project"'):]
    assert by_proj_2.count('class="run-row"') == 3
    assert "Showing 11&ndash;13 of 13" in by_proj_2
    names_2 = set(re.findall(r"acme/proj-\d{2}", by_proj_2))
    assert len(names_2) == 3
    assert names_1.isdisjoint(names_2)

    clamped = client.get("/activities/secret-scanning?projects_page=99")
    assert clamped.status_code == 200
    by_proj_clamped = clamped.text[clamped.text.index('id="by-project"'):]
    assert "Showing 11&ndash;13 of 13" in by_proj_clamped
    assert set(re.findall(r"acme/proj-\d{2}", by_proj_clamped)) == names_2


def test_secret_scanning_findings_list_paginates_ten_per_page_and_keeps_filters(client, tmp_path):
    high_rows = [(f"S{i:02d}", f"High Secret {i:02d}", "High") for i in range(1, 16)]
    low_rows = [(f"S{i:02d}", f"Low Secret {i:02d}", "Low") for i in range(1, 4)]
    project_a, _ = _seed(tmp_path, project_name="acme/app-a", report_text=_multi_row_report(high_rows))
    _seed(tmp_path, project_name="acme/app-b", report_text=_multi_row_report(low_rows))

    p1 = client.get(f"/activities/secret-scanning/findings?project_id={project_a}&severity=high")
    assert p1.status_code == 200
    assert p1.text.count('class="run-row"') == 10
    assert "Showing 1&ndash;10 of 15" in p1.text
    assert f"project_id={project_a}" in p1.text
    assert "severity=high" in p1.text
    assert "page=2" in p1.text
    assert "Low Secret" not in p1.text

    p2 = client.get(f"/activities/secret-scanning/findings?project_id={project_a}&severity=high&page=2")
    assert p2.status_code == 200
    assert p2.text.count('class="run-row"') == 5
    assert "Showing 11&ndash;15 of 15" in p2.text
    assert f"project_id={project_a}" in p2.text
    assert "severity=high" in p2.text

    clamped = client.get(f"/activities/secret-scanning/findings?project_id={project_a}&severity=high&page=99")
    assert clamped.status_code == 200
    assert clamped.text.count('class="run-row"') == 5
    assert "Showing 11&ndash;15 of 15" in clamped.text

    for bad_page in ("0", "abc"):
        fallback = client.get(
            f"/activities/secret-scanning/findings?project_id={project_a}&severity=high&page={bad_page}"
        )
        assert fallback.status_code == 200
        assert fallback.text.count('class="run-row"') == 10
        assert "Showing 1&ndash;10 of 15" in fallback.text
