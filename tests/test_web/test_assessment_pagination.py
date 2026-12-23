from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.config.ATTACHMENTS_DIR", tmp_path / "attachments")
    return TestClient(create_app())


def test_assessments_register_paginates_and_preserves_filters(client):
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/app", "acme/app", "github")
        for i in range(25):
            repo.create_assessment(
                project_id=pid,
                assessment_type="internal" if i % 2 == 0 else "third_party",
                status="in_progress",
                application_id=f"APP-{i:02d}",
                sar_number=f"SAR-{i:02d}",
            )

    p1 = client.get("/assessments")
    assert p1.status_code == 200
    assert "data-scroll-rows" not in p1.text
    assert "Showing 1&ndash;10 of 25" in p1.text

    p2 = client.get("/assessments?page=2")
    assert p2.status_code == 200
    assert "Showing 11&ndash;20 of 25" in p2.text

    p_last = client.get("/assessments?page=99")
    assert p_last.status_code == 200
    assert "Showing 21&ndash;25 of 25" in p_last.text

    p_bad = client.get("/assessments?page=bad")
    assert p_bad.status_code == 200
    assert "Showing 1&ndash;10 of 25" in p_bad.text

    filtered = client.get("/assessments?type=internal&status=in_progress&q=APP-&sort=project&page=1")
    assert filtered.status_code == 200
    assert "Showing 1&ndash;10 of 13" in filtered.text
    assert "type=internal" in filtered.text
    assert "status=in_progress" in filtered.text
    assert "q=APP-" in filtered.text
    assert "sort=project" in filtered.text
    assert "page=2" in filtered.text


def test_assessments_register_lifts_200_row_cap_for_recent_and_sorted(client):
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/big", "acme/big", "github")
        repo._conn.executemany(
            "INSERT INTO assessments (project_id, assessment_type, status, application_id, "
            "created_at, updated_at) VALUES (?, 'internal', 'ready', ?, ?, ?)",
            [
                (
                    pid,
                    f"APP-{i:03d}",
                    f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}+00:00",
                    f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}+00:00",
                )
                for i in range(205)
            ],
        )
        repo._conn.commit()

    recent_last = client.get("/assessments?page=21")
    assert recent_last.status_code == 200
    assert "Showing 201&ndash;205 of 205" in recent_last.text

    sorted_last = client.get("/assessments?sort=project&page=21")
    assert sorted_last.status_code == 200
    assert "Showing 201&ndash;205 of 205" in sorted_last.text


def test_assessments_bulk_status_preserves_page_and_filters(client):
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/bulk", "acme/bulk", "github")
        aid = repo.create_assessment(project_id=pid, assessment_type="internal", status="ready")

    resp = client.post(
        "/assessments/bulk-status",
        data={
            "ids": [str(aid)],
            "new_status": "completed",
            "type": "internal",
            "status": "ready",
            "q": "bulk",
            "sort": "project",
            "page": "3",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    location = resp.headers["location"]
    assert "type=internal" in location
    assert "status=ready" in location
    assert "q=bulk" in location
    assert "sort=project" in location
    assert "page=3" in location
    assert "updated=1" in location


def test_assessment_detail_paginates_runs_and_attachments_and_keeps_live_runs(client):
    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/detail", "acme/detail", "github")
        aid = repo.create_assessment(project_id=pid, assessment_type="internal", status="in_progress")
        oldest_running_uuid = None
        for i in range(12):
            ruuid = repo.create_run(
                project_id=pid,
                skill_id="sast",
                skill_name="SAST",
                agent_id="claude",
                confluence_urls=[],
                assessment_id=aid,
                model=f"model-{i:02d}",
            )
            if i == 0:
                oldest_running_uuid = ruuid
            else:
                repo.complete_run(
                    ruuid,
                    status="success",
                    exit_code=0,
                    duration_seconds=1.0,
                    report_path=None,
                    prompt_path=None,
                    stderr_excerpt=None,
                )
        for i in range(12):
            repo.add_attachment(
                assessment_id=aid,
                file_path=f"/tmp/att-{i:02d}.txt",
                original_name=f"att-{i:02d}.txt",
                attachment_kind="other",
            )

    html = client.get(f"/assessments/{aid}").text
    assert "data-scroll-rows" not in html
    assert "widget-scroll" not in html
    assert "Showing 1&ndash;10 of 12" in html
    assert oldest_running_uuid in html
    assert "A run is in progress." in html
    assert "att-11.txt" in html
    assert "att-00.txt" not in html

    both = client.get(f"/assessments/{aid}?runs_page=2&files_page=2")
    assert both.status_code == 200
    assert "Showing 11&ndash;12 of 12" in both.text
    assert "files_page=2" in both.text
    assert "runs_page=2" in both.text
    assert "model-00" in both.text
    assert "att-00.txt" in both.text
