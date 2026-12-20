"""Run page steps/receipt/blocked card, the live status endpoint, the
Agents page, Run Assessment starters, and SAST reviewer sign-off."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secfoo.storage.repository import RunRepository
from secfoo.web import run_status
from secfoo.web.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.web.run_status.run_dir", lambda uuid: tmp_path / "reports" / uuid)
    return TestClient(create_app())


def _run(status=None, agent_id="claude", stderr=None):
    repo = RunRepository()
    project_id = repo.upsert_project("p", "Payments API", "local")
    assessment_id = repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id=agent_id,
        confluence_urls=[], assessment_id=assessment_id,
    )
    if status:
        repo.complete_run(
            run_uuid, status=status, exit_code=1 if status == "failed" else None, duration_seconds=2.0,
            report_path=None, prompt_path=None, stderr_excerpt=stderr,
        )
    record = repo.get_run(run_uuid)
    repo.close()
    return record


def test_running_run_page_shows_live_steps(client):
    run = _run()
    resp = client.get(f"/runs/{run.run_uuid}")
    assert resp.status_code == 200
    assert f'data-live-run="/runs/{run.run_uuid}/status.json"' in resp.text
    assert "Run receipt" in resp.text
    assert 'data-state="live"' in resp.text


def test_status_json_reports_steps_and_activity(client):
    run = _run()
    data = client.get(f"/runs/{run.run_uuid}/status.json").json()
    assert data["active"] is True
    assert data["steps"][0]["label"] == "Run created"

    finished = _run(status="success")
    data = client.get(f"/runs/{finished.run_uuid}/status.json").json()
    assert data["active"] is False


def test_missing_api_key_run_shows_blocked_card_with_fix(client):
    run = _run(status="binary_not_found", agent_id="api")
    resp = client.get(f"/runs/{run.run_uuid}")
    assert "Blocked" in resp.text
    assert "No API key found for the api agent" in resp.text
    assert "ANTHROPIC_API_KEY" in resp.text
    assert "Try again" in resp.text


def test_failed_run_marks_agent_step_failed(client):
    run = _run(status="failed", stderr="rate limited")
    states = [s.state for s in run_status.run_steps(run)]
    assert states[2] == "failed"
    assert run_status.blocked_hint(run).title.startswith("Claude Code stopped with an error")


def test_successful_run_has_no_blocked_hint(client):
    assert run_status.blocked_hint(_run(status="success")) is None


# ---------- skill traceability (#93): pack/url source, "definition changed" ----------


def _run_with_skill(*, skill_id="graphql-review", skill_source=None, skill_sha256=None, skill_version=1):
    repo = RunRepository()
    project_id = repo.upsert_project("p", "Payments API", "local")
    assessment_id = repo.create_assessment(project_id=project_id, assessment_type="internal", status="ready")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id=skill_id, skill_name=skill_id, agent_id="claude",
        confluence_urls=[], assessment_id=assessment_id,
        skill_version=skill_version, skill_source=skill_source, skill_sha256=skill_sha256,
    )
    repo.complete_run(
        run_uuid, status="success", exit_code=0, duration_seconds=2.0,
        report_path=None, prompt_path=None, stderr_excerpt=None,
    )
    record = repo.get_run(run_uuid)
    repo.close()
    return record


def test_run_detail_shows_a_pack_source(client):
    run = _run_with_skill(skill_source="pack:acme-pack@abcdef0123456789", skill_sha256="a" * 64)
    assert "pack:acme-pack@abcdef0123456789" in client.get(f"/runs/{run.run_uuid}").text


def test_run_detail_shows_a_url_source_as_a_link(client):
    run = _run_with_skill(skill_source="https://example.test/review.md", skill_sha256="b" * 64)
    assert 'href="https://example.test/review.md"' in client.get(f"/runs/{run.run_uuid}").text


def test_run_detail_flags_a_changed_skill_definition(client):
    first = _run_with_skill(skill_source="user", skill_sha256="a" * 64)
    second = _run_with_skill(skill_source="user", skill_sha256="b" * 64)
    assert "definition changed" not in client.get(f"/runs/{first.run_uuid}").text
    assert "definition changed" in client.get(f"/runs/{second.run_uuid}").text


def test_agents_page_lists_every_adapter(client):
    resp = client.get("/agents")
    assert resp.status_code == 200
    for label in ("Claude Code", "Cursor", "Codex CLI", "API agent (LiteLLM)"):
        assert label in resp.text


def test_run_form_offers_starter_templates(client):
    run = _run()
    resp = client.get(f"/assessments/{run.assessment_id}/runs/new")
    assert 'data-starter-skills="sast,secret-scanning"' in resp.text
    assert "/static/js/run-form.js" in resp.text


def _finding():
    repo = RunRepository()
    project_id = repo.upsert_project("p", "Payments API", "local")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
    )
    run_id = repo.get_run(run_uuid).id
    repo.upsert_sast_finding(
        project_id=project_id, fingerprint="fp1", current_ref="F1", title="SQL Injection", severity="High",
        cwe="CWE-89", owasp=None, verdict="Confirmed", location_file="db.py", location_line="4",
        cvss_vector=None, cvss_score=8.0, run_id=run_id,
    )
    finding = repo.list_sast_findings()[0]
    repo.close()
    return finding


def test_review_signoff_round_trip(client):
    finding = _finding()
    resp = client.post(
        "/activities/sast/findings/fp1/review",
        data={"finding_id": finding.id, "review_status": "false_positive", "reviewer": "sam", "note": "test data"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    page = client.get("/activities/sast/findings/fp1").text
    assert "False positive" in page and "sam" in page

    client.post("/activities/sast/findings/fp1/review", data={"finding_id": finding.id, "review_status": "clear"})
    assert "Awaiting review" in client.get("/activities/sast/findings/fp1").text


def test_accepting_risk_requires_a_reason(client):
    finding = _finding()
    resp = client.post(
        "/activities/sast/findings/fp1/review",
        data={"finding_id": finding.id, "review_status": "accepted_risk"},
    )
    assert resp.status_code == 400


def test_review_survives_the_finding_being_seen_again(client):
    finding = _finding()
    repo = RunRepository()
    repo.review_sast_finding(finding.id, review_status="confirmed", reviewed_by="sam")
    repo.upsert_sast_finding(
        project_id=finding.project_id, fingerprint="fp1", current_ref="F2", title="SQL Injection", severity="High",
        cwe="CWE-89", owasp=None, verdict="Confirmed", location_file="db.py", location_line="4",
        cvss_vector=None, cvss_score=8.0, run_id=finding.first_seen_run_id,
    )
    assert repo.list_sast_findings()[0].review_status == "confirmed"
    repo.close()


def test_assessment_page_shows_review_pipeline_states(client):
    run = _run(status="binary_not_found", agent_id="api")
    resp = client.get(f"/assessments/{run.assessment_id}")
    assert "Review pipeline" in resp.text
    assert 'data-state="blocked"' in resp.text
    assert 'data-state="todo"' in resp.text
    assert "Agent not found" in resp.text


def test_dashboard_getting_started_checklist_tracks_real_state(client):
    resp = client.get("/")
    assert "Four steps to your first signed-off review" in resp.text
    _run(status="success")
    resp = client.get("/")
    assert resp.text.count('data-done="true"') >= 2


def test_relative_time_filter():
    from datetime import datetime, timedelta, timezone

    from secfoo.web.templating import format_ago

    now = datetime.now(timezone.utc)
    assert format_ago((now - timedelta(minutes=5)).isoformat()) == "5m ago"
    assert format_ago((now - timedelta(hours=3)).isoformat()) == "3h ago"
    assert format_ago(None) == "-"


def test_documentation_coverage_shown_when_present(client):
    run = _run(status="success")
    with RunRepository() as repo:
        repo.replace_context_sources(
            run.run_uuid,
            [
                ("https://example.com/spec", "URL", True, "ok"),
                ("notes.md", "local file", False, "<script>alert(1)</script>"),
                ("javascript:alert(1)", "other", False, "bad link"),
            ],
        )
    resp = client.get(f"/runs/{run.run_uuid}")
    assert resp.status_code == 200
    assert "Documentation coverage" in resp.text
    assert "1 of 3" in resp.text
    assert "documentation sources" in resp.text
    assert "<script>" not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text
    assert 'href="javascript:alert(1)"' not in resp.text
    assert 'href="https://example.com/spec"' in resp.text
    assert 'data-reached="true"' in resp.text
    assert 'data-reached="false"' in resp.text


def test_documentation_coverage_omitted_when_empty(client):
    run = _run(status="success")
    resp = client.get(f"/runs/{run.run_uuid}")
    assert resp.status_code == 200
    assert "Documentation coverage" not in resp.text
    assert "documentation sources" not in resp.text


def test_finding_detail_lists_every_site(client):
    """#112: a multi-site finding shows each site, not one joined path."""
    repo = RunRepository()
    project_id = repo.upsert_project("p", "Payments API", "local")
    run_uuid = repo.create_run(
        project_id=project_id, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[]
    )
    repo.upsert_sast_finding(
        project_id=project_id, fingerprint="fp2", current_ref="F6", title="Stored XSS", severity="High",
        cwe="CWE-79", owasp=None, verdict="Confirmed", location_file="server.js", location_line="135",
        locations='[{"path": "server.js", "start_line": "135", "end_line": "137"}, '
                  '{"path": "app/views/layout.html", "start_line": "75", "end_line": null}]',
        cvss_vector=None, cvss_score=None, run_id=repo.get_run(run_uuid).id,
    )
    repo.close()
    page = client.get("/activities/sast/findings/fp2").text
    assert "<code>server.js:135-137</code>" in page
    assert "<code>app/views/layout.html:75</code>" in page


def _tm_report_for_pagination(*, entry_points: int, threats: int) -> str:
    ep_rows = "\n".join(
        f"| E{i} | Entry point {i} | HTTP | GET /svc-{i}/* | B1 |"
        for i in range(1, entry_points + 1)
    )
    threat_rows = "\n".join(
        f"| T{i} | Threat item {i} | Archetype | Process | B1 | T | Medium | Gap | none |"
        for i in range(1, threats + 1)
    )
    return (
        "# Threat Modeling Report\n\n"
        "## 2. Scope & Assets\n"
        "| ID | Entry point | Interface | Route / pattern | Boundary |\n"
        "|----|-------------|-----------|-----------------|----------|\n"
        f"{ep_rows}\n\n"
        "## 3. Trust Boundaries & Data Flow\n"
        "| ID | Boundary | What crosses it |\n"
        "|----|----------|------------------|\n"
        "| B1 | Internet -> API | Public HTTP |\n\n"
        "## 8. Threat Register\n"
        "| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |\n"
        "|----|--------|-----------|-------------|----------|--------|----------|-------------|----------------|\n"
        f"{threat_rows}\n"
    )


def test_run_detail_paginates_context_sources_and_keeps_full_reached_total(client):
    run = _run(status="success")
    sources = [(f"doc-{i:02d}.md", "local file", i <= 11, f"note {i}") for i in range(1, 15)]
    with RunRepository() as repo:
        repo.replace_context_sources(run.run_uuid, sources)

    page1 = client.get(f"/runs/{run.run_uuid}").text
    assert 'id="context-sources"' in page1
    assert "Documentation coverage" in page1
    assert "(14)" in page1
    assert "11 of 14" in page1
    assert "doc-01.md" in page1 and "doc-10.md" in page1
    assert "doc-11.md" not in page1
    assert "+4 more" in page1
    assert "sources_page=2#context-sources" in page1

    page2 = client.get(f"/runs/{run.run_uuid}?sources_page=2").text
    assert "11 of 14" in page2
    assert "doc-11.md" in page2 and "doc-14.md" in page2
    assert "doc-01.md" not in page2
    assert "+4 more" not in page2


def test_run_detail_exact_ten_context_sources_has_no_pager(client):
    run = _run(status="success")
    sources = [(f"doc-{i:02d}.md", "local file", True, "ok") for i in range(1, 11)]
    with RunRepository() as repo:
        repo.replace_context_sources(run.run_uuid, sources)

    html = client.get(f"/runs/{run.run_uuid}").text
    assert "(10)" in html
    assert "10 of 10" in html
    assert "doc-10.md" in html
    assert "sources_page=" not in html
    assert "more</a>" not in html


def test_run_detail_paginates_tm_correlation_lists_and_nested_routes(tmp_path, monkeypatch):
    import json

    from secfoo.runtime.evidence import ingest_events

    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.web.routes.runs.STORE_DIR", tmp_path)
    monkeypatch.setattr("secfoo.web.run_status.run_dir", lambda uuid: tmp_path / "reports" / uuid)

    report_file = tmp_path / "tm.md"
    report_file.write_text(_tm_report_for_pagination(entry_points=13, threats=13), encoding="utf-8")

    with RunRepository() as repo:
        pid = repo.upsert_project("p-corr", "Corr API", "local")
        run_uuid = repo.create_run(
            project_id=pid, skill_id="threat-modeling", skill_name="Threat Modeling",
            agent_id="claude", confluence_urls=[],
        )
        repo.complete_run(
            run_uuid, status="success", exit_code=0, duration_seconds=1.0,
            report_path=str(report_file), prompt_path=None, stderr_excerpt=None,
        )
        run_rec = repo.get_run(run_uuid)
        repo.upsert_sca_finding(
            project_id=pid, fingerprint="fp-sca-1", run_id=run_rec.id, current_ref="D1",
            package="pyyaml", version="5.3", ecosystem="PyPI", issue="Arbitrary code execution",
            severity="High", reachability="Reachable", cve=None,
        )
        events = [
            json.dumps({
                "type": "session",
                "id": "8f8a1c2e-0000-4000-8000-000000000099",
                "language": "python",
                "runtime": "3.12",
                "source": "sensor",
                "app": "api",
                "env": "prod",
                "started_at": "2026-12-01T10:00:00Z",
            })
        ]
        # 13 matched routes under E1, plus 1 route each for E2..E13 so all 13 are live.
        for j in range(1, 14):
            events.append(json.dumps({
                "type": "hit",
                "session": "8f8a1c2e-0000-4000-8000-000000000099",
                "finding_fingerprint": "fp-sca-1",
                "symbol": "handler",
                "route": f"GET /svc-1/r{j:02d}",
                "auth": "anonymous",
                "count": 20 - j,
                "last_seen": "2026-12-01T10:05:00Z",
            }))
        for i in range(2, 14):
            events.append(json.dumps({
                "type": "hit",
                "session": "8f8a1c2e-0000-4000-8000-000000000099",
                "finding_fingerprint": "fp-sca-1",
                "symbol": "handler",
                "route": f"GET /svc-{i}/ok",
                "auth": "anonymous",
                "count": 100 - i,
                "last_seen": "2026-12-01T10:05:00Z",
            }))
        # 12 unmodeled routes.
        for k in range(1, 13):
            events.append(json.dumps({
                "type": "hit",
                "session": "8f8a1c2e-0000-4000-8000-000000000099",
                "finding_fingerprint": "fp-sca-1",
                "symbol": "handler",
                "route": f"POST /drift/r{k:02d}",
                "auth": "anonymous",
                "count": 50 - k,
                "last_seen": "2026-12-01T10:06:00Z",
            }))
        ingest_events(repo.connection, pid, events)
        repo.replace_context_sources(
            run_uuid,
            [(f"ctx-{i:02d}.md", "local file", True, "ok") for i in range(1, 13)],
        )

    client_local = TestClient(create_app())
    p1 = client_local.get(f"/runs/{run_uuid}").text
    corr_p1 = p1.split('id="tm-live-correlation"', 1)[1].split('Threat Modeling Report', 1)[0]
    ep_block_p1 = corr_p1.split('id="live-entry-points"', 1)[1].split('id="unmodeled-routes"', 1)[0]
    um_block_p1 = corr_p1.split('id="unmodeled-routes"', 1)[1].split('id="prioritized-threats"', 1)[0]
    th_block_p1 = corr_p1.split('id="prioritized-threats"', 1)[1]

    assert "(13)" in ep_block_p1 and "(12)" in um_block_p1 and "(13)" in th_block_p1
    assert ep_block_p1.count("<tr>") == 11  # 1 header + 10 rows
    assert th_block_p1.count("<tr>") == 11  # 1 header + 10 rows
    assert "entry_points_page=2#live-entry-points" in ep_block_p1
    assert "unmodeled_page=2#unmodeled-routes" in um_block_p1
    assert "threats_page=2#prioritized-threats" in th_block_p1
    assert "GET /svc-1/r01" in ep_block_p1 and "GET /svc-1/r10" in ep_block_p1
    assert "GET /svc-1/r11" not in ep_block_p1
    assert "+3 more" in ep_block_p1
    assert "POST /drift/r01" in um_block_p1 and "POST /drift/r10" in um_block_p1
    assert "POST /drift/r11" not in um_block_p1
    assert "+2 more" in um_block_p1

    # Preserves independent section params across links and clamps invalid values.
    p2 = client_local.get(f"/runs/{run_uuid}?sources_page=2&threats_page=2")
    assert p2.status_code == 200
    src_p2 = p2.text.split('id="context-sources"', 1)[1].split('id="tm-live-correlation"', 1)[0]
    corr_p2 = p2.text.split('id="tm-live-correlation"', 1)[1].split('Threat Modeling Report', 1)[0]
    th_block_p2 = corr_p2.split('id="prioritized-threats"', 1)[1]
    assert "ctx-11.md" in src_p2 and "ctx-01.md" not in src_p2
    assert th_block_p2.count("<tr>") == 4  # 1 header + 3 remaining rows
    assert "sources_page=2" in p2.text and "threats_page=2" in p2.text

    ep_p2_html = client_local.get(f"/runs/{run_uuid}?entry_points_page=2").text
    ep_block_p2 = ep_p2_html.split('id="live-entry-points"', 1)[1].split('id="unmodeled-routes"', 1)[0]
    assert ep_block_p2.count("<tr>") == 4  # 1 header + 3 remaining rows

    unmodeled_p2 = client_local.get(f"/runs/{run_uuid}?unmodeled_page=2").text
    um_block_p2 = unmodeled_p2.split('id="unmodeled-routes"', 1)[1].split('id="prioritized-threats"', 1)[0]
    assert "POST /drift/r11" in um_block_p2 and "POST /drift/r12" in um_block_p2
    assert "POST /drift/r01" not in um_block_p2

    clamped = client_local.get(f"/runs/{run_uuid}?sources_page=abc&entry_points_page=0&threats_page=999")
    assert clamped.status_code == 200
    src_clamped = clamped.text.split('id="context-sources"', 1)[1].split('id="tm-live-correlation"', 1)[0]
    th_clamped = clamped.text.split('id="prioritized-threats"', 1)[1].split('Threat Modeling Report', 1)[0]
    assert "ctx-01.md" in src_clamped
    assert th_clamped.count("<tr>") == 4  # clamped to page 2 (3 remaining rows)
