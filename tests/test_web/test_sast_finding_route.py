from __future__ import annotations

import re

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


def _seed_finding(*, project_name="acme/app", fingerprint="fp-1", **overrides):
    """The SAST dashboard reads from the persistent sast_findings table,
    not report text -- unlike every other activity dashboard, seeding a
    plain report/run here does nothing. Seed the table directly, the way
    runner.py's post-run hook would after a real `secfoo run --skill sast`.
    """
    repo = RunRepository()
    project_id = repo.upsert_project(f"https://github.com/{project_name}", project_name, "github")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
    )
    repo.complete_run(
        run_uuid, status="success", exit_code=0, duration_seconds=1.0, report_path=None,
        prompt_path=None, stderr_excerpt=None, high_count=1,
    )
    run_id = repo.get_run(run_uuid).id
    fields = {
        "current_ref": "F1",
        "title": "SQL Injection via raw query",
        "severity": "High",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "verdict": "Confirmed",
        "location_file": "app/db.py",
        "location_line": "42",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 9.1,
        "description": "Untrusted input reaches a raw SQL query.",
        "recommendation": "Use parameterized queries.",
    }
    fields.update(overrides)
    repo.upsert_sast_finding(project_id=project_id, fingerprint=fingerprint, run_id=run_id, **fields)
    repo.close()
    return project_id, fingerprint


def test_sast_dashboard_renders_empty_state(client):
    resp = client.get("/activities/sast")
    assert resp.status_code == 200
    assert "Program dashboard" in resp.text
    assert "Open findings" in resp.text


def test_sast_dashboard_renders_with_real_data(client):
    _seed_finding()
    resp = client.get("/activities/sast")
    assert resp.status_code == 200
    text = resp.text
    for marker in [
        "Program dashboard",
        "Top findings",
        "SQL Injection via raw query",
        "CWE-89",
        "app/db.py:42",
        "Verified",
        "External",
        'href="/activities/sast/findings"',
        'class="donut"',
    ]:
        assert marker in text, f"missing: {marker}"


def test_sast_dashboard_does_not_show_generic_stat_card_grid_or_severity_bar(client):
    _seed_finding()
    resp = client.get("/activities/sast")
    assert resp.status_code == 200
    assert "Projects covered" not in resp.text
    assert "Findings by severity" not in resp.text


def test_sast_findings_list_renders_empty_state(client):
    resp = client.get("/activities/sast/findings")
    assert resp.status_code == 200
    assert "All findings" in resp.text
    assert "Open (0)" in resp.text
    assert "Closed (0)" in resp.text


def test_sast_findings_list_shows_open_findings_by_default(client):
    _seed_finding()
    resp = client.get("/activities/sast/findings")
    assert resp.status_code == 200
    assert "SQL Injection via raw query" in resp.text


def test_sast_findings_list_closed_tab_shows_closed_findings(client):
    project_id, _ = _seed_finding()
    repo = RunRepository()
    repo.close_stale_sast_findings(
        project_id=project_id, run_id=1, seen_fingerprints=[], closed_at="2026-08-22T00:00:00Z"
    )
    repo.close()

    open_resp = client.get("/activities/sast/findings?status=open")
    assert "SQL Injection via raw query" not in open_resp.text

    closed_resp = client.get("/activities/sast/findings?status=closed")
    assert "SQL Injection via raw query" in closed_resp.text


def test_sast_findings_list_search_filters_findings(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection", cwe="CWE-89")
    _seed_finding(fingerprint="fp-xss", title="Reflected XSS", cwe="CWE-79")

    resp = client.get("/activities/sast/findings?q=XSS")
    assert "Reflected XSS" in resp.text
    assert "SQL Injection" not in resp.text


def test_sast_findings_list_filters_by_project(client):
    project_a, _ = _seed_finding(project_name="acme/app-a", fingerprint="fp-a", title="Finding in app A")
    _seed_finding(project_name="acme/app-b", fingerprint="fp-b", title="Finding in app B")

    resp = client.get(f"/activities/sast/findings?project_id={project_a}")
    assert "Finding in app A" in resp.text
    assert "Finding in app B" not in resp.text

    resp_all = client.get("/activities/sast/findings")
    assert "Finding in app A" in resp_all.text
    assert "Finding in app B" in resp_all.text


def test_sast_findings_list_project_dropdown_lists_scanned_projects(client):
    _seed_finding(project_name="acme/app-a")
    resp = client.get("/activities/sast/findings")
    assert "acme/app-a" in resp.text


def test_sast_finding_detail_renders_for_a_real_finding(client):
    _, fingerprint = _seed_finding()
    resp = client.get(f"/activities/sast/findings/{fingerprint}")
    assert resp.status_code == 200
    assert "SQL Injection via raw query" in resp.text
    assert "Untrusted input reaches a raw SQL query." in resp.text
    assert "Use parameterized queries." in resp.text
    assert "app/db.py:42" in resp.text
    assert "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" in resp.text


def test_sast_finding_detail_404s_for_unknown_fingerprint(client):
    resp = client.get("/activities/sast/findings/does-not-exist")
    assert resp.status_code == 404


def _set_first_seen(fingerprint: str, iso_timestamp: str) -> None:
    repo = RunRepository()
    repo._conn.execute("UPDATE sast_findings SET first_seen_at = ? WHERE fingerprint = ?", (iso_timestamp, fingerprint))
    repo._conn.commit()
    repo.close()


def test_sast_findings_list_filters_by_severity(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection", severity="High")
    _seed_finding(fingerprint="fp-debug", title="Debug mode enabled", severity="Low")

    resp = client.get("/activities/sast/findings?severity=high")
    assert "SQL Injection" in resp.text
    assert "Debug mode enabled" not in resp.text
    # The Open tab count follows the filter, so it matches what's listed.
    assert "Open (1)" in resp.text
    # The dropdown keeps the chosen severity selected.
    assert '<option value="high" selected>' in resp.text


def test_sast_findings_list_ignores_an_unknown_severity(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection", severity="High")
    resp = client.get("/activities/sast/findings?severity=bogus")
    assert resp.status_code == 200
    assert "SQL Injection" in resp.text


def test_sast_findings_list_filters_by_first_found_date_inclusive(client):
    _seed_finding(fingerprint="fp-old", title="Old finding")
    _seed_finding(fingerprint="fp-new", title="New finding")
    _set_first_seen("fp-old", "2026-01-15T10:00:00+00:00")
    _set_first_seen("fp-new", "2026-03-01T23:59:00+00:00")

    resp = client.get("/activities/sast/findings?found_from=2026-02-01")
    assert "New finding" in resp.text
    assert "Old finding" not in resp.text

    # The end date includes findings from that whole day.
    resp = client.get("/activities/sast/findings?found_from=2026-01-15&found_to=2026-01-15")
    assert "Old finding" in resp.text
    assert "New finding" not in resp.text


def test_sast_findings_list_ignores_a_malformed_date(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection")
    resp = client.get("/activities/sast/findings?found_from=not-a-date")
    assert resp.status_code == 200
    assert "SQL Injection" in resp.text


def test_sast_findings_list_tab_links_keep_filters_and_encode_search(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection", severity="High")
    resp = client.get("/activities/sast/findings?severity=high&q=a%26b")
    # "&" in the search text must be encoded, or it would split the query.
    assert "q=a%26b" in resp.text
    assert "status=closed" in resp.text and "severity=high" in resp.text


def test_sast_findings_list_no_match_offers_to_clear_filters(client):
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection", severity="High")
    resp = client.get("/activities/sast/findings?severity=critical")
    assert "match these filters" in resp.text
    assert "Clear filters" in resp.text


def test_sast_findings_list_accepts_the_all_projects_option(client):
    # The "All projects" option submits project_id= (empty); this used to 422.
    _seed_finding(fingerprint="fp-sqli", title="SQL Injection")
    resp = client.get("/activities/sast/findings?status=open&project_id=&severity=&found_from=&found_to=&q=")
    assert resp.status_code == 200
    assert "SQL Injection" in resp.text


def test_sast_findings_list_paginates_ten_per_page_and_keeps_filters(client):
    for i in range(15):
        _seed_finding(
            fingerprint=f"fp-{i:02d}",
            title=f"Finding #{i:02d}",
            severity="High",
            cvss_score=9.0 - (i * 0.1),
        )

    p1 = client.get("/activities/sast/findings?status=open&severity=high&q=Finding")
    assert p1.status_code == 200
    assert "Showing 1&ndash;10 of 15" in p1.text
    assert p1.text.count('class="run-row"') == 10
    assert "severity=high" in p1.text
    assert "q=Finding" in p1.text
    assert "page=2" in p1.text

    p2 = client.get("/activities/sast/findings?status=open&severity=high&q=Finding&page=2")
    assert p2.status_code == 200
    assert "Showing 11&ndash;15 of 15" in p2.text
    assert p2.text.count('class="run-row"') == 5

    clamped = client.get("/activities/sast/findings?status=open&page=99")
    assert clamped.status_code == 200
    assert "Showing 11&ndash;15 of 15" in clamped.text
    assert clamped.text.count('class="run-row"') == 5


def test_sast_dashboard_caps_top_findings_at_ten_with_view_all(client):
    for i in range(12):
        _seed_finding(fingerprint=f"fp-{i:02d}", title=f"Finding #{i:02d}", cvss_score=9.9 - i * 0.1)

    resp = client.get("/activities/sast")
    assert resp.status_code == 200
    top_section = resp.text[resp.text.index("Top findings"):resp.text.index('id="by-project"')]
    assert top_section.count('class="run-row"') == 10
    assert "Finding #09" in top_section
    assert "Finding #10" not in top_section
    assert "(12)" in top_section
    assert "Showing 10 of 12" in top_section
    assert 'class="widget-foot__link" href="/activities/sast/findings"' in top_section


def test_sast_dashboard_caps_top_cwes_at_ten_with_an_other_row(client):
    # 12 CWEs with two findings each: top 10 have 2 findings, Other CWEs (2) has 4.
    for i in range(12):
        for j in range(2):
            _seed_finding(fingerprint=f"fp-{i:02d}-{j}", cwe=f"CWE-{100 + i}")

    resp = client.get("/activities/sast")
    assert resp.status_code == 200
    assert "data-scroll-rows" not in resp.text
    assert resp.text.count('class="severity-bar__label u-w-8rem">CWE-') == 10
    assert "Other CWEs (2)" in resp.text
    other_block = resp.text[resp.text.index("Other CWEs (2)"):resp.text.index("Top findings")]
    assert '<span class="severity-bar__count">4</span>' in other_block
    # Bars scale to the largest row, here the four findings grouped under Other.
    assert resp.text.count('data-bar-width="50.0"') == 10
    assert resp.text.count('data-bar-width="100.0"') == 1


def test_sast_dashboard_paginates_by_project_in_place(client):
    for i in range(13):
        _seed_finding(project_name=f"acme/proj-{i:02d}", fingerprint=f"fp-{i:02d}")

    p1 = client.get("/activities/sast")
    assert p1.status_code == 200
    assert "data-scroll-rows" not in p1.text
    by_proj_1 = p1.text[p1.text.index('id="by-project"'):]
    assert "(13)" in by_proj_1
    assert by_proj_1.count('class="run-row"') == 10
    assert "Showing 1&ndash;10 of 13" in by_proj_1
    assert "projects_page=2#by-project" in by_proj_1
    names_1 = set(re.findall(r"acme/proj-\d{2}", by_proj_1))
    assert len(names_1) == 10

    p2 = client.get("/activities/sast?projects_page=2")
    by_proj_2 = p2.text[p2.text.index('id="by-project"'):]
    assert by_proj_2.count('class="run-row"') == 3
    assert "Showing 11&ndash;13 of 13" in by_proj_2
    names_2 = set(re.findall(r"acme/proj-\d{2}", by_proj_2))
    assert len(names_2) == 3
    assert names_1.isdisjoint(names_2)

    for page, shown, expected_names in (
        ("99", "11&ndash;13", names_2),
        ("0", "1&ndash;10", names_1),
        ("abc", "1&ndash;10", names_1),
    ):
        resp = client.get(f"/activities/sast?projects_page={page}")
        assert resp.status_code == 200
        by_proj = resp.text[resp.text.index('id="by-project"'):]
        assert f"Showing {shown} of 13" in by_proj
        assert set(re.findall(r"acme/proj-\d{2}", by_proj)) == expected_names
