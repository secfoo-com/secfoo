"""Tests for correlating live sensor traffic with threat-model entry points (#70)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secfoo.report import sca as sca_report
from secfoo.report.architecture import extract_entry_points, extract_trust_boundaries
from secfoo.runtime.correlation import correlate_project_traffic, match_route
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app

_TM_REPORT_WITH_ENTRY_POINTS = """# Threat Modeling Report

## 1. Executive Summary
Internet upload endpoint exposes parsing dependencies.
**Overall risk rating:** High
**Model depth:** Full

## 2. Scope & Assets
| ID | Entry point | Interface | Route / pattern | Boundary |
|----|-------------|-----------|-----------------|----------|
| E1 | Public upload API | HTTP | POST /upload | B1 |
| E2 | User profile lookup | HTTP | GET /users/{id} | B1 |
| E3 | Internal admin export | HTTP | POST /admin/export | B2 |

## 3. Trust Boundaries & Data Flow
| ID | Boundary | What crosses it |
|----|----------|------------------|
| B1 | Internet -> API | Unauthenticated HTTPS payloads |
| B2 | Ops VPN -> Admin | Privileged export jobs |

## 8. Threat Register
| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |
|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|
| T1 | Unvisited admin privilege escalation | Missing authorization check | Process | B2 | E | High | Gap | none |
| T2 | Malicious YAML deserialization on upload | Unsafe deserialization | Process | B1 | T | Medium | Gap | none |
| T3 | Mitigated session fixation | Weak session validation | Data Flow | B1 | S | Low | Mitigated | tests/test_auth.py |
"""

_LEGACY_TM_REPORT_WITHOUT_ENTRY_POINTS = """# Threat Modeling Report

## 1. Executive Summary
**Overall risk rating:** Medium
**Model depth:** Lightweight

## 2. Scope & Assets
Just prose describing the upload endpoint.

## 8. Threat Register
| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |
|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|
| T1 | Legacy threat | Missing auth | Process | B1 | E | Medium | Gap | none |
"""

_SCA_REPORT = """# Software Composition Analysis Report

## 1. Executive Summary
**Overall risk rating:** High

## 2. Dependency Inventory
| Package | Version | Direct/Transitive | Ecosystem | Source manifest |
|---------|---------|--------------------|-----------|------------------|
| pyyaml | 5.3 | Direct | Python | requirements.txt |

## 3. Risk Register
| ID | Package | Version | Issue | Severity | Reachability | Fixed in |
|----|---------|---------|-------|----------|--------------|----------|
| D1 | pyyaml | 5.3 | Arbitrary code execution | High | Reachable | 6.0 |

## 4. Detailed Findings

### [HIGH] D1: pyyaml@5.3 — Arbitrary code execution
- **Package / version:** pyyaml 5.3, **CVE:** unverified, **Severity:** High
- **Reachability:** Reachable, evidence in upload handler
- **Fixed in:** 6.0
- **Recommendation:** Upgrade to 6.0
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.web.routes.runs.STORE_DIR", tmp_path)
    return {"db_path": db_path, "reports_dir": reports_dir, "tmp_path": tmp_path}


def test_entry_point_parser_handles_present_and_absent_tables():
    eps = extract_entry_points(_TM_REPORT_WITH_ENTRY_POINTS)
    assert len(eps) == 3
    assert eps[0] == {
        "id": "E1",
        "entry_point": "Public upload API",
        "interface": "HTTP",
        "route": "POST /upload",
        "boundary": "B1",
    }
    bounds = extract_trust_boundaries(_TM_REPORT_WITH_ENTRY_POINTS)
    assert bounds["B1"]["boundary"] == "Internet -> API"

    assert extract_entry_points(_LEGACY_TM_REPORT_WITHOUT_ENTRY_POINTS) == []


def test_route_matching_exact_templated_wildcard_and_unmatched():
    assert match_route("POST /upload", "POST /upload")
    assert match_route("POST /upload/", "POST /upload")
    assert not match_route("GET /upload", "POST /upload")
    assert match_route("GET /users/42", "GET /users/{id}")
    assert match_route("GET /items/abc-1", "GET /items/:id")
    assert match_route("GET /api/v2/orders", "/api/*")
    assert not match_route("POST /debug/shell", "POST /upload")


def test_correlation_prioritizes_live_gaps_and_surfaces_in_web_ui(env, monkeypatch):
    monkeypatch.setattr("secfoo.web.sca_dashboard.osv.enrich_lookups", lambda repo, keys, **kw: False)
    tm_path = env["reports_dir"] / "tm.md"
    tm_path.write_text(_TM_REPORT_WITH_ENTRY_POINTS, encoding="utf-8")
    sca_path = env["reports_dir"] / "sca.md"
    sca_path.write_text(_SCA_REPORT, encoding="utf-8")
    sca_fp = sca_report.findings_with_fingerprints(_SCA_REPORT)[0]["fingerprint"]

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "acme/api", "github")
        tm_uuid = repo.create_run(
            project_id=pid, skill_id="threat-modeling", skill_name="Threat Modeling",
            agent_id="claude", confluence_urls=[],
        )
        repo.complete_run(
            tm_uuid, status="success", exit_code=0, duration_seconds=1.0,
            report_path=str(tm_path), prompt_path=None, stderr_excerpt=None,
            high_count=1, medium_count=1, low_count=1,
        )
        sca_uuid = repo.create_run(
            project_id=pid, skill_id="sca-reachability", skill_name="SCA Reachability",
            agent_id="claude", confluence_urls=[],
        )
        repo.complete_run(
            sca_uuid, status="success", exit_code=0, duration_seconds=1.0,
            report_path=str(sca_path), prompt_path=None, stderr_excerpt=None,
            high_count=1,
        )
        sca_run = repo.get_run(sca_uuid)
        repo.upsert_sca_finding(
            project_id=pid, fingerprint=sca_fp, run_id=sca_run.id, current_ref="D1",
            package="pyyaml", version="5.3", ecosystem="PyPI", issue="Arbitrary code execution",
            severity="High", reachability="Reachable", cve=None,
        )

        # Ingest live traffic: POST /upload (modeled E1 on B1) and POST /shadow/debug (unmodeled!)
        ingest_events(
            repo.connection,
            pid,
            [
                json.dumps(
                    {
                        "type": "session",
                        "id": "8f8a1c2e-0000-4000-8000-000000000010",
                        "language": "python",
                        "runtime": "3.12.4",
                        "source": "sensor",
                        "app": "api",
                        "env": "prod",
                        "started_at": "2026-11-28T10:00:00Z",
                    }
                ),
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000010",
                        "finding_fingerprint": sca_fp,
                        "symbol": "yaml.load",
                        "route": "POST /upload",
                        "auth": "anonymous",
                        "count": 15,
                        "last_seen": "2026-11-28T10:05:00Z",
                    }
                ),
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000010",
                        "finding_fingerprint": sca_fp,
                        "symbol": "yaml.unsafe_load",
                        "route": "POST /shadow/debug",
                        "auth": "anonymous",
                        "count": 3,
                        "last_seen": "2026-11-28T10:06:00Z",
                    }
                ),
            ],
        )

        corr = correlate_project_traffic(repo, pid)
        assert [ep.id for ep in corr.live_entry_points] == ["E1"]
        assert corr.live_entry_points[0].citation == "Reached via E1 (B1: Internet -> API)"
        assert [r["route"] for r in corr.unmodeled_routes] == ["POST /shadow/debug"]
        # Live Gap T2 (Medium on B1) MUST sort ahead of unvisited Gap T1 (High on B2)!
        assert [t["id"] for t in corr.prioritized_threats] == ["T2", "T1", "T3"]
        assert corr.prioritized_threats[0]["seen_in_production"] is True
        assert corr.prioritized_threats[1]["seen_in_production"] is False

    client = TestClient(create_app())

    # 1. Project page shows live entry points + unmodeled drift
    proj_html = client.get(f"/projects/{pid}").text
    assert "Public upload API" in proj_html
    assert "POST /shadow/debug" in proj_html
    assert "Unmodeled entry points (threat-model drift)" in proj_html

    # Re-run endpoint queues execute_runs with unmodeled route context
    rerun_calls = []

    class _SyncThread:
        def __init__(self, target, daemon=True):
            self._target = target

        def start(self):
            self._target()

    monkeypatch.setattr("secfoo.web.routes.projects.threading.Thread", _SyncThread)
    monkeypatch.setattr(
        "secfoo.web.routes.projects.execute_runs",
        lambda **kw: rerun_calls.append(
            {
                "skill_ids": kw["skill_ids"],
                "context_text": Path(kw["context_sources"][0].location).read_text(encoding="utf-8"),
            }
        )
        or [],
    )
    post_resp = client.post(f"/projects/{pid}/threat-modeling/rerun", follow_redirects=False)
    assert post_resp.status_code == 303
    assert len(rerun_calls) == 1
    assert rerun_calls[0]["skill_ids"] == ["threat-modeling"]
    assert "POST /shadow/debug" in rerun_calls[0]["context_text"]

    # 2. Threat model run page shows correlation & Seen in production
    run_html = client.get(f"/runs/{tm_uuid}").text
    assert "Live traffic correlation" in run_html
    assert "Seen in production" in run_html
    assert "POST /shadow/debug" in run_html

    # 3. Threat modeling dashboard orders T2 before T1
    tm_dash_html = client.get("/activities/threat-modeling").text
    assert "Seen in production" in tm_dash_html
    assert tm_dash_html.index("T2") < tm_dash_html.index("T1")

    # 4. SCA list + detail pages show Reached via E1 (B1: Internet -> API)
    sca_list_html = client.get("/activities/sca-reachability/vulnerabilities").text
    assert "Reached via E1 (B1: Internet -&gt; API)" in sca_list_html
