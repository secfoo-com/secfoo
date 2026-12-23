"""Threat-modeling dashboard pagination and View all pages (#398).

The dashboard used to render 175 recurring patterns, 131 unmitigated threats
and an unbounded "Needs rework" list on one page, and the accepted /
assumptions / post-build pages had no paging at all. Every widget now shows
at most ten rows (or ten projects in the STRIDE selector).
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app
from secfoo.web.pagination import PAGE_SIZE

REPORT = """\
# Threat Model Report

## 1. Executive Summary

**Overall risk rating:** Medium
**Model depth:** Full

## 3. Trust Boundaries & Data Flow

| ID | Boundary | What crosses it |
|----|----------|------------------|
| B1 | Internet -> API | HTTPS request |

## 4. Assumptions

{assumptions}

## 8. Threat Register

| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |
|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|
{threats}
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    return {"tmp": tmp_path}


def _seed_model(
    env,
    repo: RunRepository,
    name: str,
    *,
    archetype: str,
    disposition: str = "Gap",
    assumption: str = "",
    threat: str = "Unauthenticated call to internal svc",
):
    pid = repo.upsert_project(f"https://github.com/{name}", name, "github")
    aid = repo.create_assessment(project_id=pid, assessment_type="internal", status="ready")
    assumptions = (
        f"| X1 | {assumption} | Falsified | checked |" if assumption else "| X1 | Holds | Holds | ok |"
    )
    threats = (
        f"| T1 | {threat} | {archetype} | Process | B1 | E | High | {disposition} | none |"
    )
    report_path = env["tmp"] / f"{name.replace('/', '_')}.md"
    report_path.write_text(REPORT.format(assumptions=assumptions, threats=threats), encoding="utf-8")
    uuid = repo.create_run(
        project_id=pid, skill_id="threat-modeling", skill_name="Threat Modeling",
        agent_id="claude", confluence_urls=[], assessment_id=aid,
    )
    repo.complete_run(
        uuid, status="success", exit_code=0, duration_seconds=1.0,
        report_path=str(report_path), prompt_path=None, stderr_excerpt=None,
    )
    return pid


def test_recurring_patterns_and_gap_threats_are_capped_with_view_all(env):
    with RunRepository() as repo:
        for i in range(1, 16):
            _seed_model(env, repo, f"acme/sys-{i:02d}", archetype=f"Archetype {i:02d}")
    client = TestClient(create_app())

    dash = client.get("/activities/threat-modeling").text
    assert dash.count('<li class="pattern-row') == PAGE_SIZE
    gap_card = dash[dash.index('id="tm-gap-threats"'):dash.index('id="by-project"')]
    assert gap_card.count('class="run-row" data-href=') == PAGE_SIZE
    assert 'href="/activities/threat-modeling/patterns">View all &rarr;' in dash
    assert 'href="/activities/threat-modeling/gaps">View all &rarr;' in dash
    assert 'Showing 10 of 15' in dash
    from pathlib import Path
    tm_partial = (Path(__file__).resolve().parents[2] / "src" / "secfoo" / "web" / "templates"
                  / "activities" / "threat_modeling_dashboard.html").read_text(encoding="utf-8")
    assert "data-scroll-rows" not in tm_partial


    patterns = client.get("/activities/threat-modeling/patterns")
    assert patterns.status_code == 200
    assert patterns.text.count('<li class="pattern-row') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 15" in patterns.text

    patterns2 = client.get("/activities/threat-modeling/patterns?page=2")
    assert patterns2.text.count('<li class="pattern-row') == 5
    assert "Showing 11&ndash;15 of 15" in patterns2.text
    # Every archetype appears exactly once across the two pages.
    assert all(f"Archetype {i:02d}" in patterns.text + patterns2.text for i in range(1, 16))
    assert not any(
        f"Archetype {i:02d}" in patterns.text and f"Archetype {i:02d}" in patterns2.text
        for i in range(1, 16)
    )

    gaps = client.get("/activities/threat-modeling/gaps")
    assert gaps.status_code == 200
    assert gaps.text.count('class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 15" in gaps.text
    assert 'href="/activities/threat-modeling/gaps?page=2#gaps"' in gaps.text

    gaps2 = client.get("/activities/threat-modeling/gaps?page=2")
    assert gaps2.text.count('class="run-row"') == 5
    assert "Showing 11&ndash;15 of 15" in gaps2.text

    # The project filter narrows the gap list and is preserved by the pager.
    filtered = client.get("/activities/threat-modeling/gaps", params={"project_id": "14"})
    assert filtered.text.count('class="run-row"') == 1
    assert "acme/sys-14" in filtered.text
    assert "Showing 1&ndash;1 of 1" in filtered.text


def test_stride_selector_and_needs_rework_page_at_ten(env):
    with RunRepository() as repo:
        for i in range(1, 16):
            _seed_model(env, repo, f"acme/sys-{i:02d}", archetype=f"Archetype {i:02d}")
        for i in range(1, 13):
            pid = repo.upsert_project(f"https://github.com/acme/unmodeled-{i:02d}", f"acme/unmodeled-{i:02d}", "github")
            repo.create_assessment(project_id=pid, assessment_type="internal", status="ready")
    client = TestClient(create_app())

    dash = client.get("/activities/threat-modeling").text
    select = dash[dash.index('<select class="select" name="stride_project"'):dash.index("</select>")]
    assert select.count("<option") == PAGE_SIZE
    assert "tm_stride_page=2#tm-stride" in dash
    assert dash.count('class="rework-row ') == PAGE_SIZE
    assert "tm_rework_page=2#tm-rework" in dash

    stride2 = client.get("/activities/threat-modeling", params={"tm_stride_page": "2"}).text
    select2 = stride2[stride2.index('<select class="select" name="stride_project"'):stride2.index("</select>")]
    assert select2.count("<option") == 5
    assert "acme/sys-15" in select2

    # Selecting a project off the first page keeps it in the selector so the
    # matrix and the dropdown agree.
    selected = client.get(
        "/activities/threat-modeling", params={"stride_project": "15", "tm_stride_page": "1"}
    ).text
    select_sel = selected[selected.index('<select class="select" name="stride_project"'):selected.index("</select>")]
    assert 'value="15"' in select_sel
    assert "acme/sys-15" in selected

    rework2 = client.get("/activities/threat-modeling", params={"tm_rework_page": "2"}).text
    assert rework2.count('class="rework-row ') == 2


@pytest.mark.parametrize(
    ("path", "marker", "labels"),
    [
        ("/activities/threat-modeling/accepted", "<td>Accepted threat", "threat_acceptances"),
        ("/activities/threat-modeling/assumptions", "<td>Assumption number", "assumptions"),
        ("/activities/threat-modeling/post-build", "<td>Miss", "post_build"),
    ],
)
def test_threat_modeling_sub_pages_paginate_at_ten(env, path, marker, labels):
    with RunRepository() as repo:
        pid = _seed_model(env, repo, "acme/app", archetype="Archetype 01", assumption="Assumption number 1 is false")
        if labels == "threat_acceptances":
            for i in range(1, 13):
                repo.create_threat_acceptance(
                    project_id=pid, threat_ref=f"T{100 + i}", title=f"Accepted threat {i}",
                    justification="j", accepted_by="Jane Doe",
                )
        elif labels == "assumptions":
            # One comes from the seeded report; add 11 more in the same report.
            pass
        elif labels == "post_build":
            for i in range(1, 13):
                repo.create_post_build_finding(
                    project_id=pid, title=f"Miss {i}", discovered_at=f"2026-01-{i:02d}",
                )
    client = TestClient(create_app())

    if labels == "assumptions":
        with RunRepository() as repo:
            # Replace the report with one carrying 12 falsified assumptions.
            rows = "\n".join(
                f"| X{i} | Assumption number {i} is false | Falsified | note |" for i in range(1, 13)
            )
            [run] = repo.list_runs(project_id=pid, limit=10)
            from pathlib import Path
            Path(run.report_path).write_text(
                REPORT.format(assumptions=rows, threats="| T1 | Threat | A | Process | B1 | E | High | Gap | none |"),
                encoding="utf-8",
            )

    first = client.get(path)
    assert first.status_code == 200
    assert first.text.count(f"{marker}") == PAGE_SIZE
    assert "Showing 1&ndash;10 of 12" in first.text
    assert f'href="{path}?page=2"' in first.text

    second = client.get(path, params={"page": "2"})
    assert second.text.count(f"{marker}") == 2
    assert "Showing 11&ndash;12 of 12" in second.text


def test_by_project_table_pages_at_ten(env):
    """The shared By project table keeps its own pager and no scroll box."""
    with RunRepository() as repo:
        for i in range(1, 16):
            _seed_model(env, repo, f"acme/sys-{i:02d}", archetype=f"Archetype {i:02d}")
    client = TestClient(create_app())

    first = client.get("/activities/threat-modeling")
    assert first.status_code == 200
    assert "data-scroll-rows" not in first.text
    by_project = first.text[first.text.index('id="by-project"'):]
    assert "(15)" in by_project
    assert by_project.count('class="run-row"') == PAGE_SIZE
    assert "Showing 1&ndash;10 of 15" in by_project
    assert "projects_page=2#by-project" in by_project

    second = client.get("/activities/threat-modeling", params={"projects_page": "2"})
    assert second.status_code == 200
    by_project_2 = second.text[second.text.index('id="by-project"'):]
    assert by_project_2.count('class="run-row"') == 5
    assert "Showing 11&ndash;15 of 15" in by_project_2

    # The pager keeps the other widgets' page parameters.
    paged = client.get(
        "/activities/threat-modeling", params={"tm_stride_page": "2", "projects_page": "1"}
    )
    by_project_paged = paged.text[paged.text.index('id="by-project"'):]
    assert "tm_stride_page=2" in by_project_paged
    assert "projects_page=2#by-project" in by_project_paged
