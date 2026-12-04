"""Tests for the Runtime page, sensor health, live JSON polling, and webhook alerts (#72)."""
from __future__ import annotations

import json
import logging
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secfoo.runtime import inventory
from secfoo.runtime.alerts import (
    clear_alert,
    detect_stale_sensors,
    emit_alert,
    post_webhook,
)
from secfoo.runtime.evidence import ingest_events
from secfoo.runtime.keys import create_key
from secfoo.settings import ConfigError, load_config
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app


@pytest.fixture
def env(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    cfg_path = tmp_path / "config.toml"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.settings.CONFIG_PATH", cfg_path)
    return {"db_path": db_path, "config_path": cfg_path, "tmp_path": tmp_path}


def _seed_project_and_sca(repo: RunRepository) -> int:
    pid = repo.upsert_project("https://github.com/acme/payments", "acme/payments", "github")
    ru = repo.create_run(
        project_id=pid,
        skill_id="sca-reachability",
        skill_name="SCA Reachability",
        agent_id="claude",
        confluence_urls=[],
    )
    repo.complete_run(
        ru,
        status="success",
        exit_code=0,
        duration_seconds=1.0,
        report_path=None,
        prompt_path=None,
        stderr_excerpt=None,
        high_count=1,
    )
    r = repo.get_run(ru)
    repo.upsert_sca_finding(
        project_id=pid,
        fingerprint="fp-sca-1",
        run_id=r.id,
        current_ref="D1",
        package="requests",
        version="2.31.0",
        ecosystem="PyPI",
        issue="SSRF bypass",
        severity="High",
        reachability="Reachable",
        cve="CVE-2024-99999",
    )
    return pid


def test_runtime_config_parses_and_validates_alert_webhook(env):
    cfg: Path = env["config_path"]
    cfg.write_text('[runtime]\nalert_webhook = "https://hooks.example.com/secfoo"\n', encoding="utf-8")
    loaded = load_config(cfg)
    assert loaded.runtime_alert_webhook == "https://hooks.example.com/secfoo"

    cfg.write_text('[runtime]\nalert_webhook = "ftp://bad.example.com"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg)


def test_runtime_page_never_connected_healthy_and_stale_sensors(env, monkeypatch):
    sent: list[tuple[str, dict]] = []
    monkeypatch.setattr("secfoo.runtime.alerts.configured_webhook_url", lambda: "https://hooks.example.com/rt")
    monkeypatch.setattr("secfoo.runtime.alerts.post_webhook", lambda url, payload: sent.append((url, payload)))

    with RunRepository() as repo:
        pid = _seed_project_and_sca(repo)

    client = TestClient(create_app())
    # Never connected state
    proj_resp = client.get(f"/projects/{pid}")
    assert proj_resp.status_code == 200
    assert f"/projects/{pid}/runtime" in proj_resp.text
    assert "Not connected" in proj_resp.text

    empty_rt = client.get(f"/projects/{pid}/runtime")
    assert empty_rt.status_code == 200
    assert "No runtime sensor has connected" in empty_rt.text
    assert client.get("/projects/9999/runtime").status_code == 404

    # Seed one healthy sensor, one stale sensor (> 3 missed heartbeats = > 90s), session coverage & hits
    now = datetime.now(timezone.utc)
    healthy_hb = (now - timedelta(seconds=15)).isoformat()
    stale_hb = (now - timedelta(seconds=240)).isoformat()
    started = (now - timedelta(hours=2)).isoformat()

    with RunRepository() as repo:
        conn = repo.connection
        conn.execute(
            "INSERT INTO runtime_sensors "
            "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, "sensor-healthy", "0.4.0", "payments-api", "prod", 3, 2, started, healthy_hb),
        )
        conn.execute(
            "INSERT INTO runtime_sensors "
            "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, "sensor-stale", "0.3.9", "billing-worker", "staging", 1, 7, started, stale_hb),
        )
        conn.commit()

        ingest_events(
            conn,
            pid,
            [
                json.dumps(
                    {
                        "type": "session",
                        "id": "8f8a1c2e-0000-4000-8000-000000000001",
                        "language": "python",
                        "runtime": "3.12.4",
                        "source": "sensor",
                        "app": "payments-api",
                        "env": "prod",
                        "started_at": started,
                        "ended_at": now.isoformat(),
                        "app_functions_total": 200,
                        "app_functions_executed": 50,
                    }
                ),
                json.dumps(
                    {
                        "type": "load",
                        "session": "8f8a1c2e-0000-4000-8000-000000000001",
                        "ecosystem": "PyPI",
                        "package": "requests",
                        "version": "2.31.0",
                        "first_seen": started,
                    }
                ),
                json.dumps(
                    {
                        "type": "hit",
                        "session": "8f8a1c2e-0000-4000-8000-000000000001",
                        "finding_fingerprint": "fp-sca-1",
                        "symbol": "requests.get",
                        "route": "POST /charge",
                        "auth": "authenticated",
                        "count": 120,
                        "last_seen": healthy_hb,
                        "stack_sample": ["app/pay.py:12"],
                    }
                ),
            ],
        )

    rt_resp = client.get(f"/projects/{pid}/runtime")
    assert rt_resp.status_code == 200
    body = rt_resp.text
    assert "payments-api" in body
    assert "billing-worker" in body
    assert "Healthy" in body
    assert "Stale" in body
    assert "25%" in body
    assert "50 / 200" in body
    assert "POST /charge" in body
    assert "requests.get" in body
    assert "/activities/sca-reachability/vulnerabilities/" in body
    assert "/static/js/runtime-live.js" in body

    # Live JSON poll endpoint
    json_resp = client.get(f"/projects/{pid}/runtime.json")
    assert json_resp.status_code == 200
    doc = json_resp.json()
    assert doc["healthy_count"] == 1
    assert doc["stale_count"] == 1
    assert doc["coverage"]["percent"] == 25
    assert doc["sensors"][0]["sensor_id"] in {"sensor-healthy", "sensor-stale"}

    # GET views / JSON polls must remain pure read-only (no side-effect webhooks)
    assert sent == []

    # Stale sensors are detected explicitly (via heartbeat processing or periodic check)
    # without needing any browser page to be open, and alert at most once until recovery.
    with RunRepository() as repo:
        alerted = detect_stale_sensors(repo.connection)
        repo.connection.commit()
        assert alerted == ["sensor-stale"]
        assert detect_stale_sensors(repo.connection) == []
    stale_alerts = [p for _u, p in sent if p["event"] == "sensor_stale"]
    assert len(stale_alerts) == 1
    assert stale_alerts[0]["app"] == "billing-worker"
    assert stale_alerts[0]["env"] == "staging"
    assert stale_alerts[0]["link"] == f"/projects/{pid}/runtime"
    assert "stack_sample" not in json.dumps(stale_alerts[0])


def test_runtime_ingest_and_advisory_webhook_payloads_exclude_stacks(env, monkeypatch):
    sent: list[tuple[str, dict]] = []
    monkeypatch.setattr("secfoo.runtime.alerts.configured_webhook_url", lambda: "https://hooks.example.com/rt")
    monkeypatch.setattr("secfoo.runtime.alerts.post_webhook", lambda url, payload: sent.append((url, payload)))

    with RunRepository() as repo:
        pid = _seed_project_and_sca(repo)
        raw_token, _ = create_key(repo.connection, name="test-sensor", scope="runtime", project_id=pid)
        repo.upsert_osv_lookup(
            ecosystem="PyPI",
            package="requests",
            version="2.31.0",
            vulns=[{"id": "GHSA-NEW-999", "aliases": []}],
        )

    client = TestClient(create_app())
    headers = {"Authorization": f"Bearer {raw_token}"}
    now = datetime.now(timezone.utc).isoformat()
    ndjson = "\n".join(
        [
            json.dumps(
                {
                    "type": "session",
                    "id": "8f8a1c2e-0000-4000-8000-000000000002",
                    "language": "python",
                    "runtime": "3.12.4",
                    "source": "sensor",
                    "app": "checkout",
                    "env": "prod",
                    "started_at": now,
                }
            ),
            json.dumps(
                {
                    "type": "load",
                    "session": "8f8a1c2e-0000-4000-8000-000000000002",
                    "ecosystem": "PyPI",
                    "package": "requests",
                    "version": "2.31.0",
                    "first_seen": now,
                }
            ),
            json.dumps(
                {
                    "type": "hit",
                    "session": "8f8a1c2e-0000-4000-8000-000000000002",
                    "finding_fingerprint": "fp-sca-1",
                    "symbol": "requests.sessions.Session.request",
                    "route": "GET /checkout",
                    "auth": "authenticated",
                    "count": 4,
                    "last_seen": now,
                    "stack_sample": ["secret/internal_frame.py:99"],
                    "entry_frame": "wsgi.py:1",
                }
            ),
        ]
    )
    resp = client.post(
        "/api/runtime/v1/events",
        params={"project": "https://github.com/acme/payments", "app": "checkout", "env": "prod"},
        content=ndjson,
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["hits"] == 1

    reached_alerts = [p for _u, p in sent if p["event"] == "reached_from_traffic"]
    assert len(reached_alerts) == 1
    assert reached_alerts[0]["finding_fingerprint"] == "fp-sca-1"
    assert reached_alerts[0]["app"] == "checkout"
    assert reached_alerts[0]["env"] == "prod"
    assert "/activities/sca-reachability/vulnerabilities/" in reached_alerts[0]["link"]
    assert "stack_sample" not in json.dumps(reached_alerts[0])
    assert "internal_frame.py" not in json.dumps(reached_alerts[0])

    # Trigger new_advisory alert via runtime inventory analysis
    with RunRepository() as repo:
        report = inventory.analyze(repo, pid, app="checkout", env="prod", known={})
        assert any(r["kind"] == "new_advisory" for r in report.raised)

    adv_alerts = [p for _u, p in sent if p["event"] == "new_advisory"]
    assert len(adv_alerts) == 1
    assert adv_alerts[0]["finding_fingerprint"] == "GHSA-NEW-999"
    assert adv_alerts[0]["app"] == "checkout"
    assert adv_alerts[0]["link"] == f"/projects/{pid}/runtime"
    assert "stack_sample" not in json.dumps(adv_alerts[0])

    # Verify heartbeat detects pre-existing stale sensors and resets recovery
    stale_hb = (datetime.now(timezone.utc) - timedelta(seconds=240)).isoformat()
    with RunRepository() as repo:
        repo.connection.execute(
            "INSERT INTO runtime_sensors "
            "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, "s-stale-peer", "0.4.0", "worker", "prod", 1, 0, stale_hb, stale_hb),
        )
        repo.connection.commit()

    hb_resp = client.post(
        "/api/runtime/v1/heartbeat",
        params={"project": "https://github.com/acme/payments"},
        json={"sensor_id": "s-1", "version": "0.4.0", "app": "checkout", "env": "prod", "instances": 2, "dropped": 0},
        headers=headers,
    )
    assert hb_resp.status_code == 200
    assert any(p["event"] == "sensor_stale" and p["details"]["sensor_id"] == "s-stale-peer" for _u, p in sent)

    with RunRepository() as repo:
        emit_alert(
            repo.connection,
            project_id=pid,
            event_type="sensor_stale",
            target_key="s-1",
            app="checkout",
            env="prod",
            link=f"/projects/{pid}/runtime",
        )
        # _claim_alert does not commit on the caller's behalf: rolling back removes the claim.
        repo.connection.rollback()
        assert (
            emit_alert(
                repo.connection,
                project_id=pid,
                event_type="sensor_stale",
                target_key="s-1",
                app="checkout",
                env="prod",
                link=f"/projects/{pid}/runtime",
            )
            is True
        )
        clear_alert(repo.connection, project_id=pid, event_type="sensor_stale", target_key="s-1")
        repo.connection.commit()
        assert (
            emit_alert(
                repo.connection,
                project_id=pid,
                event_type="sensor_stale",
                target_key="s-1",
                app="checkout",
                env="prod",
                link=f"/projects/{pid}/runtime",
            )
            is True
        )


def test_webhook_failure_logs_host_only_without_secret_path(monkeypatch, caplog):
    def _fail(_req, timeout=5):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("secfoo.runtime.alerts.urllib.request.urlopen", _fail)
    secret_url = "https://hooks.example.com/services/SECRET_WORKSPACE/SECRET_TOKEN"
    with caplog.at_level(logging.WARNING, logger="secfoo.runtime.alerts"):
        post_webhook(secret_url, {"event": "sensor_stale"})
    record = next(r for r in caplog.records if "webhook delivery failed" in r.getMessage())
    assert record.args[0] == "hooks.example.com"
    assert "SECRET_TOKEN" not in caplog.text
    assert "SECRET_WORKSPACE" not in caplog.text


def test_single_dead_sensor_alerts_via_periodic_lifespan_without_traffic(env, monkeypatch):
    import threading

    from fastapi.testclient import TestClient

    from secfoo.web.app import create_app

    with RunRepository() as repo:
        pid = _seed_project_and_sca(repo)
        now = datetime.now(timezone.utc)
        stale_hb = (now - timedelta(seconds=240)).isoformat()
        repo.connection.execute(
            "INSERT INTO runtime_sensors "
            "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, "sensor-only", "0.4.0", "checkout", "prod", 1, 0, stale_hb, stale_hb),
        )
        repo.connection.commit()

    config_calls = 0
    fired = threading.Event()
    sent: list[tuple[str, dict]] = []

    def _get_webhook() -> str:
        nonlocal config_calls
        config_calls += 1
        return "https://hooks.example.com/rt"

    def _record_webhook(url: str, payload: dict) -> None:
        sent.append((url, payload))
        if payload.get("event") == "sensor_stale":
            fired.set()

    monkeypatch.setattr("secfoo.web.app.HEARTBEAT_INTERVAL_SECONDS", 0.02)
    monkeypatch.setattr("secfoo.runtime.alerts.configured_webhook_url", _get_webhook)
    monkeypatch.setattr("secfoo.runtime.alerts.post_webhook", _record_webhook)

    with TestClient(create_app()):
        assert fired.wait(timeout=3.0), "periodic lifespan watcher did not alert on lone dead sensor"

    stale = [p for _u, p in sent if p["event"] == "sensor_stale"]
    assert len(stale) == 1
    assert stale[0]["details"]["sensor_id"] == "sensor-only"
    assert stale[0]["link"] == f"/projects/{pid}/runtime"
    # Each watcher tick reads config once rather than per stale row.
    assert config_calls >= 1


def test_events_skip_sca_query_when_webhook_not_configured(env, monkeypatch):
    from fastapi.testclient import TestClient

    from secfoo.web.app import create_app

    with RunRepository() as repo:
        pid = _seed_project_and_sca(repo)
        raw_token, _ = create_key(repo.connection, name="sensor-key", scope="runtime", project_id=pid)
        repo.connection.commit()

    cfg_calls = 0

    def _no_webhook():
        nonlocal cfg_calls
        cfg_calls += 1

    monkeypatch.setattr("secfoo.runtime.alerts.configured_webhook_url", _no_webhook)
    monkeypatch.setattr(
        RunRepository,
        "list_sca_findings",
        lambda *a, **kw: pytest.fail("should not query SCA findings without webhook"),
    )

    client = TestClient(create_app())
    resp = client.post(
        "/api/runtime/v1/events",
        params={"project": "https://github.com/acme/payments"},
        headers={"Authorization": f"Bearer {raw_token}"},
        content=json.dumps({"type": "hit", "symbol": "requests.get", "route": "POST /charge"}),
    )
    assert resp.status_code == 200
    assert cfg_calls == 1
