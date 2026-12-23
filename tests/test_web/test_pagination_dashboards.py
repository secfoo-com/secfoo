"""Server-side paging for the Responsible AI, Third-Party and generic dashboards (#400).

Before #400 these pages loaded every row and hid the overflow behind a
scrolling box. The tests below keep them honest about three things: no
template renders more than PAGE_SIZE rows, the totals on the stat cards
still describe the whole dataset, and each pager reads its *own* query
parameter so several paginated widgets can live on one page.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web import responsible_ai_dashboard
from secfoo.web.app import create_app
from secfoo.web.pagination import PAGE_SIZE

RAI_SKILL_ID = "responsible-ai-compliance"
CUSTOM_SKILL_ID = "api-hygiene"


@pytest.fixture
def env(tmp_path, monkeypatch, _isolated_custom_skills):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return {"home": _isolated_custom_skills, "tmp": tmp_path}


def _write_custom_skill(home: Path, skill_id: str) -> None:
    skills_dir = home / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / f"{skill_id}.md").write_text(
        f"---\nid: {skill_id}\nname: Api Hygiene\ndescription: Custom skill\n"
        "version: 1\n---\n\nInspect target.\n",
        encoding="utf-8",
    )


def _rated_assessment(repo: RunRepository, name: str, *, rating: str, status: str = "ready") -> int:
    """An assessment whose newest successful RAI run carries a rating."""
    pid = repo.upsert_project(f"https://github.com/{name}", name, "github")
    aid = repo.create_assessment(project_id=pid, assessment_type="internal", status=status)
    run_uuid = repo.create_run(
        project_id=pid, skill_id=RAI_SKILL_ID, skill_name="Responsible AI Compliance",
        agent_id="claude", confluence_urls=[], assessment_id=aid,
    )
    repo.complete_run(
        run_uuid, status="success", exit_code=0, duration_seconds=1.0,
        report_path=None, prompt_path=None, stderr_excerpt=None, overall_rating=rating,
    )
    return aid


def _stat(html: str, label: str) -> str:
    match = re.search(
        rf'stat-card__value[^"]*">\s*([^<\s]+)\s*</span>\s*'
        rf'<span class="stat-card__label[^"]*">\s*{re.escape(label)}\s*<',
        html,
        re.DOTALL,
    )
    assert match, f"no stat card labelled {label!r}"
    return match.group(1)


def test_responsible_ai_page_paginates_rated_assessments_but_keeps_global_totals(env):
    ratings = ("low", "medium", "high")
    with RunRepository() as repo:
        for i in range(13):
            _rated_assessment(repo, f"acme/app-{i:02d}", rating=ratings[i % 3])
    client = TestClient(create_app())

    first = client.get("/responsible-ai")
    assert first.status_code == 200
    assert first.text.count('<tr class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 13" in first.text
    assert 'href="/responsible-ai?page=2"' in first.text
    # Stat cards count all rated assessments, not just the visible page.
    assert _stat(first.text, "Assessments with a risk rating") == "13"
    assert _stat(first.text, "High-risk") == "4"
    assert _stat(first.text, "Moderate-risk") == "4"
    assert _stat(first.text, "Low-risk") == "5"

    second = client.get("/responsible-ai?page=2")
    assert second.status_code == 200
    assert second.text.count('<tr class="run-row"') == 3
    assert "Showing 11&ndash;13 of 13" in second.text
    assert _stat(second.text, "Assessments with a risk rating") == "13"
    # Out-of-range pages clamp instead of rendering an empty table.
    assert client.get("/responsible-ai?page=99").text.count('<tr class="run-row"') == 3


def test_third_party_page_paginates_assessments_and_ccm_domains_independently(env):
    with RunRepository() as repo:
        for i in range(12):
            pid = repo.upsert_project(
                f"https://github.com/acme/vendor-{i:02d}", f"acme/vendor-{i:02d}", "github"
            )
            repo.create_assessment(project_id=pid, assessment_type="third_party", status="ready")
    client = TestClient(create_app())

    first = client.get("/third-party")
    assert first.status_code == 200
    assert first.text.count('<tr class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 12" in first.text
    # 17 CCM domains, paged with their own parameter and anchor.
    assert first.text.count('class="conformance-bar"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 17" in first.text
    assert "ccm_page=2#ccm" in first.text

    second = client.get("/third-party?page=2")
    assert second.text.count('<tr class="run-row"') == 2
    assert "Showing 11&ndash;12 of 12" in second.text
    # The other widget stays on its own page.
    assert second.text.count('class="conformance-bar"') == PAGE_SIZE

    ccm_second = client.get("/third-party?ccm_page=2")
    assert ccm_second.text.count('class="conformance-bar"') == 7
    assert "Showing 11&ndash;17 of 17" in ccm_second.text
    # ...while the assessment table stays on page one.
    assert ccm_second.text.count('<tr class="run-row"') == PAGE_SIZE


def test_generic_register_is_paged_and_filtered_in_sql(env):
    _write_custom_skill(env["home"], CUSTOM_SKILL_ID)
    titles = ["Rate 50% cap", "Rate 50x cap"] + [f"Finding {i}" for i in range(2, 12)]
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "acme/api", "github")
        run_uuid = repo.create_run(
            project_id=pid, skill_id=CUSTOM_SKILL_ID, skill_name="Api Hygiene",
            agent_id="claude", confluence_urls=[],
        )
        repo.complete_run(
            run_uuid, status="success", exit_code=0, duration_seconds=1.0,
            report_path=None, prompt_path=None, stderr_excerpt=None,
        )
        run_id = repo.get_run(run_uuid).id
        for i, title in enumerate(titles):
            repo.upsert_generic_finding(
                project_id=pid, skill_id=CUSTOM_SKILL_ID, fingerprint=f"g-{i}",
                run_id=run_id, finding_ref=f"G-{i}", title=title,
                severity="High" if i % 2 == 0 else "Medium",
                verdict="Confirmed", cwe="CWE-79",
                seen_at=f"2026-01-{i + 1:02d}T00:00:00+00:00",
            )
    client = TestClient(create_app())
    url = f"/activities/{CUSTOM_SKILL_ID}"
    count_rows = lambda html: html.count("<code>G-")

    first = client.get(url)
    assert first.status_code == 200
    assert count_rows(first.text) == PAGE_SIZE
    assert "Showing 1&ndash;10 of 12" in first.text
    assert 'findings_page=2#findings' in first.text

    second = client.get(url, params={"findings_page": "2"})
    assert count_rows(second.text) == 2
    assert "Showing 11&ndash;12 of 12" in second.text

    # Filters now go through SQL, so the open/closed tabs and the pager
    # describe the filtered set rather than the unfiltered register.
    high = client.get(url, params={"severity": "high"})
    assert count_rows(high.text) == 6
    assert "Showing 1&ndash;6 of 6" in high.text
    assert count_rows(client.get(url, params={"verdict": "CONFIRMED"}).text) == PAGE_SIZE

    # Literal LIKE wildcards must not widen a search (#400): "50%" matches
    # the literal percentage title only, and "_" is not a single-char glob.
    literal = client.get(url, params={"q": "50%"})
    assert count_rows(literal.text) == 1
    assert "Rate 50% cap" in literal.text
    assert "Rate 50x cap" not in literal.text
    underscore = client.get(url, params={"q": "50_"})
    assert count_rows(underscore.text) == 0


def test_generic_activity_by_project_table_pages_at_ten(env):
    """The shared By project table is capped at 10 rows on custom-skill pages."""
    _write_custom_skill(env["home"], CUSTOM_SKILL_ID)
    with RunRepository() as repo:
        for i in range(13):
            pid = repo.upsert_project(
                f"https://github.com/acme/proj-{i:02d}", f"acme/proj-{i:02d}", "github"
            )
            run_uuid = repo.create_run(
                project_id=pid, skill_id=CUSTOM_SKILL_ID, skill_name="Api Hygiene",
                agent_id="claude", confluence_urls=[],
            )
            repo.complete_run(
                run_uuid, status="success", exit_code=0, duration_seconds=1.0,
                report_path=None, prompt_path=None, stderr_excerpt=None,
            )
    client = TestClient(create_app())
    url = f"/activities/{CUSTOM_SKILL_ID}"

    first = client.get(url)
    assert first.status_code == 200
    assert "data-scroll-rows" not in first.text
    by_project = first.text[first.text.index('id="by-project"'):]
    assert "(13)" in by_project
    assert by_project.count('class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 13" in by_project
    assert "projects_page=2#by-project" in by_project
    names_1 = set(re.findall(r"acme/proj-\d{2}", by_project))
    assert len(names_1) == 10

    second = client.get(url, params={"projects_page": "2"})
    assert second.status_code == 200
    by_project_2 = second.text[second.text.index('id="by-project"'):]
    assert by_project_2.count('class="run-row"') == 3
    assert "Showing 11&ndash;13 of 13" in by_project_2
    names_2 = set(re.findall(r"acme/proj-\d{2}", by_project_2))
    assert len(names_2) == 3
    assert names_1.isdisjoint(names_2)

    clamped = client.get(url, params={"projects_page": "99"})
    assert clamped.status_code == 200
    by_project_clamped = clamped.text[clamped.text.index('id="by-project"'):]
    assert "Showing 11&ndash;13 of 13" in by_project_clamped
    assert set(re.findall(r"acme/proj-\d{2}", by_project_clamped)) == names_2

    # Another widget's page parameter leaves the By project table on page one.
    findings_paged = client.get(url, params={"findings_page": "2"})
    by_project_other = findings_paged.text[findings_paged.text.index('id="by-project"'):]
    assert by_project_other.count('class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 13" in by_project_other


def test_rai_dashboard_pager_reads_its_named_query_params():
    """A shared partial has many pagers; each must read its *own* parameter."""
    dash = responsible_ai_dashboard.ResponsibleAiDashboard()
    dash.finding_rows = [{"title": f"F{i}"} for i in range(23)]
    dash.systems = [{"project_display_name": f"sys-{i}"} for i in range(12)]
    dash.heatmap = [
        {"dimension": "Documentation", "cells": [{"status": "adequate"}] * 12},
        {"dimension": "Auditability & recourse", "cells": [{"status": "partial"}] * 12},
    ]

    out = responsible_ai_dashboard.paginate_dashboard(
        dash,
        base_url=f"/activities/{RAI_SKILL_ID}",
        query_params=[("rai_findings_page", "2"), ("rai_columns_page", "2")],
        page_values={"rai_findings_page": "2", "rai_columns_page": "2"},
    )

    findings = out["rai_findings_page"]
    assert (findings.page, findings.total, findings.param) == (2, 23, "rai_findings_page")
    assert [row["title"] for row in out["rai_finding_rows"]] == [f"F{i}" for i in range(10, 20)]
    assert "rai_findings_page=3#rai-findings" in findings.next_url
    # The other widget's parameter is preserved in this widget's links.
    assert "rai_columns_page=2" in findings.next_url

    columns = out["rai_heatmap_page"]
    assert columns.page == 2
    assert len(out["rai_heatmap_columns"]) == 2
    assert all(len(row["cells"]) == 2 for row in out["rai_heatmap_rows"])
