"""Pagination and SQL-limit tests for /projects/{id} and /projects/{id}/runtime (#394)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from secfoo.report import sca as sca_report
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app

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


def _build_tm_report() -> str:
    ep_rows = [
        f"| E{i} | Entry point {i} | HTTP | /ep-{i}/* | B1 |"
        for i in range(1, 13)
    ]
    return "\n".join(
        [
            "# Threat Modeling Report",
            "",
            "## 1. Executive Summary",
            "**Overall risk rating:** High",
            "**Model depth:** Full",
            "",
            "## 2. Scope & Assets",
            "| ID | Entry point | Interface | Route / pattern | Boundary |",
            "|----|-------------|-----------|-----------------|----------|",
            *ep_rows,
            "",
            "## 3. Trust Boundaries & Data Flow",
            "| ID | Boundary | What crosses it |",
            "|----|----------|------------------|",
            "| B1 | Internet -> API | HTTPS payloads |",
            "",
            "## 8. Threat Register",
            "| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |",
            "|----|--------|-----------|-------------|----------|--------|----------|--------------|-----------------|",
            "| T1 | Injection | Injection | Process | B1 | T | High | Gap | none |",
            "",
        ]
    )


def _tbody_rows(html: str, anchor: str) -> int:
    start = html.index(anchor)
    tbody_start = html.index("<tbody", start)
    tbody_end = html.index("</tbody>", tbody_start)
    return len(re.findall(r"<tr\b", html[tbody_start:tbody_end]))


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.web.routes.runs.STORE_DIR", tmp_path)
    monkeypatch.setattr("secfoo.web.sca_dashboard.osv.enrich_lookups", lambda repo, keys, **kw: False)

    tm_path = reports_dir / "tm.md"
    tm_path.write_text(_build_tm_report(), encoding="utf-8")
    sca_path = reports_dir / "sca.md"
    sca_path.write_text(_SCA_REPORT, encoding="utf-8")
    sca_fp = sca_report.findings_with_fingerprints(_SCA_REPORT)[0]["fingerprint"]

    now = datetime.now(timezone.utc)
    started = (now - timedelta(hours=2)).isoformat()
    recent = (now - timedelta(seconds=10)).isoformat()

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/paged", "acme/paged", "github")

        # 12 runs (> 1 page)
        for i in range(12):
            skill_id = "threat-modeling" if i == 11 else ("sca-reachability" if i == 10 else "sast")
            skill_name = "Threat Modeling" if i == 11 else ("SCA Reachability" if i == 10 else "SAST")
            report_path = str(tm_path) if i == 11 else (str(sca_path) if i == 10 else None)
            ru = repo.create_run(
                project_id=pid,
                skill_id=skill_id,
                skill_name=skill_name,
                agent_id=f"agent-{i:02d}",
                confluence_urls=[],
            )
            repo.complete_run(
                ru,
                status="success",
                exit_code=0,
                duration_seconds=float(i + 1),
                report_path=report_path,
                prompt_path=None,
                stderr_excerpt=None,
                high_count=1 if report_path else 0,
            )
            if i == 10:
                sca_run = repo.get_run(ru)
                repo.upsert_sca_finding(
                    project_id=pid,
                    fingerprint=sca_fp,
                    run_id=sca_run.id,
                    current_ref="D1",
                    package="pyyaml",
                    version="5.3",
                    ecosystem="PyPI",
                    issue="Arbitrary code execution",
                    severity="High",
                    reachability="Reachable",
                    cve=None,
                )

        conn = repo.connection
        # 12 sensors (> 1 page)
        for i in range(12):
            conn.execute(
                "INSERT INTO runtime_sensors "
                "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pid, f"sensor-{i:02d}", "1.0.0", f"app-{i:02d}", "prod", 1, 0, started, recent),
            )
        conn.commit()

        events: list[str] = [
            json.dumps(
                {
                    "type": "session",
                    "id": "8f8a1c2e-0000-4000-8000-000000000099",
                    "language": "python",
                    "runtime": "3.12.4",
                    "source": "sensor",
                    "app": "app-00",
                    "env": "prod",
                    "started_at": started,
                    "ended_at": now.isoformat(),
                    "app_functions_total": 100,
                    "app_functions_executed": 25,
                }
            )
        ]
        # 35 newly loaded packages (breaks old SQL LIMIT 30)
        for i in range(35):
            events.append(
                json.dumps(
                    {
                        "type": "load",
                        "session": "8f8a1c2e-0000-4000-8000-000000000099",
                        "ecosystem": "PyPI",
                        "package": f"pkg-{i:02d}",
                        "version": "1.0.0",
                        "first_seen": (now - timedelta(minutes=i)).isoformat(),
                    }
                )
            )
        # Entry point E1 has 12 matched routes (+2 more), E2..E12 have 1 each (>10 entry points)
        for r_idx in range(12):
            events.append(
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000099",
                        "finding_fingerprint": sca_fp,
                        "symbol": f"yaml.fn_{r_idx:02d}",
                        "route": f"GET /ep-1/r-{r_idx:02d}",
                        "auth": "authenticated",
                        "count": 20 - r_idx,
                        "last_seen": recent,
                    }
                )
            )
        for ep_idx in range(2, 13):
            events.append(
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000099",
                        "finding_fingerprint": sca_fp,
                        "symbol": f"yaml.ep_{ep_idx:02d}",
                        "route": f"GET /ep-{ep_idx}/item",
                        "auth": "anonymous",
                        "count": 5,
                        "last_seen": recent,
                    }
                )
            )
        # 12 unmodeled routes (> 1 page)
        for u_idx in range(12):
            events.append(
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000099",
                        "finding_fingerprint": sca_fp,
                        "symbol": f"yaml.unmodeled_{u_idx:02d}",
                        "route": f"POST /shadow/r-{u_idx:02d}",
                        "auth": "anonymous",
                        "count": 2,
                        "last_seen": recent,
                    }
                )
            )
        ingest_events(conn, pid, events)

        # 55 runtime findings (breaks old SQL LIMIT 50)
        for i in range(55):
            conn.execute(
                "INSERT INTO runtime_findings "
                "(project_id, kind, ecosystem, package, version, advisory, scanned_versions, apps, first_seen_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    pid,
                    "unscanned",
                    "PyPI",
                    f"rf-pkg-{i:02d}",
                    "0.1.0",
                    f"ADV-{i:02d}",
                    "[]",
                    '["app-00"]',
                    started,
                    (now - timedelta(minutes=i)).isoformat(),
                ),
            )
        conn.commit()

    return pid


def test_project_detail_paginates_tables_and_caps_nested_routes(seeded):
    client = TestClient(create_app())
    resp = client.get(f"/projects/{seeded}")
    assert resp.status_code == 200
    html = resp.text

    assert "data-scroll-rows" not in html
    assert _tbody_rows(html, 'id="entry-point-correlation"') == 10
    from secfoo.web.templating import ordered_skills

    assert _tbody_rows(html, 'id="project-activities"') == min(10, len(ordered_skills()))
    assert _tbody_rows(html, 'id="project-runs"') == 10
    assert "+2 more" in html
    assert "Showing 1&ndash;10 of 12" in html

    # Second page on runs preserves entry_points_page param and shows remaining 2 runs
    p2 = client.get(f"/projects/{seeded}?runs_page=2&entry_points_page=2&unmodeled_page=2")
    assert p2.status_code == 200
    assert _tbody_rows(p2.text, 'id="project-runs"') == 2
    assert _tbody_rows(p2.text, 'id="entry-point-correlation"') == 2
    assert "Showing 11&ndash;12 of 12" in p2.text
    assert "entry_points_page=2" in p2.text
    assert "unmodeled_page=2" in p2.text

    # Out-of-range page clamps cleanly to last page
    clamped = client.get(f"/projects/{seeded}?runs_page=999")
    assert clamped.status_code == 200
    assert _tbody_rows(clamped.text, 'id="project-runs"') == 2


def test_project_runtime_paginates_all_tables_and_lifts_sql_caps(seeded):
    client = TestClient(create_app())
    resp = client.get(f"/projects/{seeded}/runtime")
    assert resp.status_code == 200
    html = resp.text

    assert "data-scroll-rows" not in html
    assert _tbody_rows(html, 'id="runtime-sensors"') == 10
    assert _tbody_rows(html, 'id="runtime-routes"') == 10
    assert _tbody_rows(html, 'id="runtime-packages"') == 10
    assert _tbody_rows(html, 'id="runtime-functions"') == 10
    assert _tbody_rows(html, 'id="runtime-findings"') == 10

    # Full totals prove old SQL LIMIT 30 / LIMIT 50 are gone
    assert "Showing 1&ndash;10 of 35" in html
    assert "Showing 1&ndash;10 of 55" in html
    assert '<span class="stat-card__value" id="runtime-healthy-count">12</span>' in html

    # Last pages of packages (page 4 -> 5 rows) and findings (page 6 -> 5 rows)
    tail = client.get(f"/projects/{seeded}/runtime?packages_page=4&findings_page=6&sensors_page=2")
    assert tail.status_code == 200
    assert _tbody_rows(tail.text, 'id="runtime-packages"') == 5
    assert _tbody_rows(tail.text, 'id="runtime-findings"') == 5
    assert _tbody_rows(tail.text, 'id="runtime-sensors"') == 2
    assert "Showing 31&ndash;35 of 35" in tail.text
    assert "Showing 51&ndash;55 of 55" in tail.text
    assert "packages_page=4" in tail.text
    assert "findings_page=6" in tail.text

    # Clamping works past last page
    clamped = client.get(f"/projects/{seeded}/runtime?findings_page=999")
    assert clamped.status_code == 200
    assert _tbody_rows(clamped.text, 'id="runtime-findings"') == 5

    # JSON polling endpoint retains its existing contract
    data = client.get(f"/projects/{seeded}/runtime.json").json()
    assert data["healthy_count"] == 12
    assert data["stale_count"] == 0
    assert len(data["coverage"]["routes_seen"]) == 35
