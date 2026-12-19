from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from jinja2 import Environment, FileSystemLoader

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app
from secfoo.web.pagination import PAGE_SIZE, paginate, parse_page

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "src" / "secfoo" / "web" / "templates"


def test_parse_page_handles_invalid_and_non_positive():
    assert parse_page(None) == 1
    assert parse_page("") == 1
    assert parse_page("0") == 1
    assert parse_page("-4") == 1
    assert parse_page("abc") == 1
    assert parse_page(0) == 1
    assert parse_page(3) == 3
    assert parse_page(" 7 ") == 7


def test_paginate_first_middle_last_and_clamping():
    assert PAGE_SIZE == 10

    p1 = paginate(169, 1, base_url="/items")
    assert (p1.page, p1.pages, p1.total, p1.first, p1.last, p1.offset, p1.limit) == (
        1, 17, 169, 1, 10, 0, 10
    )
    assert p1.prev_url is None
    assert p1.next_url == "/items?page=2"

    pm = paginate(169, 2, base_url="/items")
    assert (pm.page, pm.first, pm.last, pm.offset) == (2, 11, 20, 10)
    assert pm.prev_url == "/items?page=1"
    assert pm.next_url == "/items?page=3"

    pl = paginate(169, 17, base_url="/items")
    assert (pl.page, pl.first, pl.last, pl.offset) == (17, 161, 169, 160)
    assert pl.prev_url == "/items?page=16"
    assert pl.next_url is None

    clamped = paginate(25, 99, base_url="/items")
    assert (clamped.page, clamped.pages, clamped.first, clamped.last) == (3, 3, 21, 25)
    assert clamped.next_url is None

    low = paginate(25, "nope", base_url="/items")
    assert low.page == 1


def test_paginate_empty_list():
    page = paginate(0, 5, base_url="/items")
    assert (page.page, page.pages, page.total, page.first, page.last, page.offset) == (
        1, 1, 0, 0, 0, 0
    )
    assert page.prev_url is None
    assert page.next_url is None
    assert page.page_links == []


def test_paginate_preserves_query_params_and_supports_custom_param_and_anchor():
    page = paginate(
        45,
        2,
        base_url="/activities/sast/findings",
        query_params={
            "status": "open",
            "severity": "high",
            "q": "a&b",
            "empty": "",
            "missing": None,
            "gaps_page": "9",
        },
        param="gaps_page",
        anchor="gaps",
    )
    assert page.prev_url == "/activities/sast/findings?status=open&severity=high&q=a%26b&gaps_page=1#gaps"
    assert page.next_url == "/activities/sast/findings?status=open&severity=high&q=a%26b&gaps_page=3#gaps"
    assert page.param == "gaps_page"


def test_paginate_ellipses_for_many_pages():
    page = paginate(169, 8, base_url="/items")
    nums = [num for num, _ in page.page_links]
    assert nums == [1, None, 7, 8, 9, None, 17]


def test_macro_rendering_pager_view_all_and_heading():
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    tpl = env.from_string(
        '{% from "_macros.html" import pager, view_all, widget_heading %}'
        '{{ widget_heading("Unmitigated threats", 131) }}'
        '{{ pager(page) }}'
        '{{ view_all(10, 131, "/activities/sast/findings") }}'
    )
    page = paginate(169, 2, base_url="/activities/sast/findings", query_params={"status": "open"})
    html = tpl.render(page=page)
    assert "Unmitigated threats" in html
    assert "(131)" in html
    assert 'aria-label="Pagination"' in html
    assert "Showing 11&ndash;20 of 169" in html
    assert 'aria-current="page"' in html
    assert "status=open&amp;page=1" in html
    assert "status=open&amp;page=3" in html
    assert "&hellip;" in html
    assert "Showing 10 of 131" in html
    assert "View all" in html
    assert 'href="/activities/sast/findings"' in html


def test_repository_counts_and_offsets(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/app", "acme/app", "github")
        run_id = None
        for i in range(4):
            ruuid = repo.create_run(
                project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
            )
            repo.complete_run(
                ruuid, status="success", exit_code=0, duration_seconds=float(i),
                report_path=None, prompt_path=None, stderr_excerpt=None,
            )
            run_id = repo.get_run(ruuid).id
        assert repo.count_runs(project_id=pid, skill_id="sast", status="success") == 4
        assert len(repo.list_runs(project_id=pid, limit=2, offset=2)) == 2

        for i in range(3):
            repo.create_assessment(
                project_id=pid,
                assessment_type="internal",
                application_id=f"APP-{i}",
                sar_number=f"SAR-{i}",
                status="in_progress",
            )
        assert repo.count_assessments(assessment_type="internal", search="APP-1") == 1
        assert repo.count_assessments(assessment_type="internal", search="acme") == 3
        assert len(repo.list_assessments(assessment_type="internal", limit=2, offset=1)) == 2

        for i in range(3):
            repo.create_post_build_finding(
                project_id=pid,
                title=f"PB-{i}",
                discovered_at=f"2026-12-0{i + 1}T00:00:00+00:00",
                description="d",
            )
        assert repo.count_post_build_findings(project_id=pid) == 3
        assert len(repo.list_post_build_findings(project_id=pid, limit=2, offset=1)) == 2

        for i in range(3):
            repo.create_threat_acceptance(
                project_id=pid, threat_ref=f"T-{i}", title=f"TA-{i}",
                justification="ok", accepted_by="alice", status="active",
            )
        assert repo.count_threat_acceptances(project_id=pid, status="active") == 3
        assert len(repo.list_threat_acceptances(project_id=pid, status="active", limit=2, offset=1)) == 2

        for i in range(3):
            repo.upsert_sca_finding(
                project_id=pid, fingerprint=f"sca-{i}", run_id=run_id,
                current_ref=f"SCA-{i}", package=f"pkg-{i}", version="1.0",
                cve=f"CVE-2026-{i}", issue="vuln", reachability="reachable",
                severity="high", reachability_evidence="e", recommendation="r",
            )
            repo.upsert_secret_finding(
                project_id=pid, fingerprint=f"sec-{i}", run_id=run_id,
                current_ref=f"SEC-{i}", secret_type="token", location_file=f"f{i}.py",
                location_line="1", locations="1", code_region_hash=f"h{i}",
                source="code", validity="unknown", severity="high",
                evidence="e", exposure="e", remediation="r",
            )
            repo.upsert_generic_finding(
                project_id=pid, skill_id="custom-check", fingerprint=f"gen-{i}",
                run_id=run_id, finding_ref=f"G-{i}", title=f"Gen {i}", severity="medium",
            )
        assert repo.count_sca_findings(project_id=pid, status="open") == 3
        assert len(repo.list_sca_findings(project_id=pid, status="open", limit=2, offset=1)) == 2
        assert repo.count_secret_findings(project_id=pid, status="open") == 3
        assert len(repo.list_secret_findings(project_id=pid, status="open", limit=2, offset=1)) == 2
        assert repo.count_generic_findings(skill_id="custom-check", project_id=pid, status="open") == 3
        assert len(repo.list_generic_findings(skill_id="custom-check", limit=2, offset=1)) == 2

        for idx, sev in enumerate(("High", "Info", "Informational")):
            repo.upsert_sast_finding(
                project_id=pid, fingerprint=f"sast-{idx}", run_id=run_id,
                current_ref=f"S-{idx}", title=f"SAST {idx}", severity=sev,
                cwe="CWE-79", owasp="A03", verdict="Confirmed",
                location_file="app.py", location_line="1",
                cvss_vector="", cvss_score=float(10 - idx),
                description="d", recommendation="r",
            )
        repo._conn.execute(
            "UPDATE sast_findings SET first_seen_at = ? WHERE fingerprint = ?",
            ("2026-01-10T10:00:00+00:00", "sast-0"),
        )
        repo._conn.execute(
            "UPDATE sast_findings SET first_seen_at = ? WHERE fingerprint = ?",
            ("2026-02-10T10:00:00+00:00", "sast-1"),
        )
        repo._conn.execute(
            "UPDATE sast_findings SET first_seen_at = ? WHERE fingerprint = ?",
            ("2026-02-20T10:00:00+00:00", "sast-2"),
        )
        repo._conn.commit()
        assert repo.count_sast_findings(project_id=pid, status="open", severity="info") == 2
        assert repo.count_sast_findings(
            project_id=pid, status="open", found_from="2026-02-01", found_to="2026-02-15"
        ) == 1
        assert len(repo.list_sast_findings(project_id=pid, status="open", limit=2, offset=1)) == 2
    assert TestClient(create_app()) is not None


def test_paging_through_tied_rows_returns_each_row_exactly_once(tmp_path, monkeypatch):
    """Rows with the same score and timestamp must not repeat or vanish across pages."""
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/app", "acme/app", "github")
        ruuid = repo.create_run(
            project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
        )
        run_id = repo.get_run(ruuid).id
        total = 25
        for idx in range(total):
            repo.upsert_sast_finding(
                project_id=pid, fingerprint=f"tied-{idx}", run_id=run_id,
                current_ref=f"S-{idx}", title=f"Tied {idx}", severity="High",
                cwe="CWE-79", owasp="A03", verdict="Confirmed",
                location_file="app.py", location_line=str(idx),
                cvss_vector="", cvss_score=7.5,
                description="d", recommendation="r",
            )
        repo._conn.execute("UPDATE sast_findings SET last_seen_at = '2026-03-01T00:00:00+00:00'")
        repo._conn.commit()

        seen = []
        for page in range(3):
            rows = repo.list_sast_findings(
                project_id=pid, status="open", limit=PAGE_SIZE, offset=page * PAGE_SIZE
            )
            seen.extend(row.fingerprint for row in rows)
        # Ties are broken by id, newest first, so every page boundary is stable.
        assert seen == [f"tied-{idx}" for idx in reversed(range(total))]
