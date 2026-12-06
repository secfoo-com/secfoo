"""Tests for automation run reporting, trigger provenance, outbox, and env-var key (#241)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import urllib.error
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from secfoo import cloud
from secfoo.agents.base import AgentResult
from secfoo.cli import app
from secfoo.runner import execute_runs
from secfoo.storage.models import RunRecord
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app


class _FakeHTTPResponse:
    def __init__(self, body: dict):
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _setup_target_and_fake_agent(monkeypatch, tmp_path, *, status: str = "success"):
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")

    reports_root = tmp_path / "reports"
    reports_root.mkdir(exist_ok=True)
    monkeypatch.setattr("secfoo.runner.run_dir", lambda ru: reports_root / ru)
    monkeypatch.setattr("secfoo.runner.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "missing-cloud.toml")
    monkeypatch.setattr("secfoo.cli.CLOUD_CONFIG_PATH", tmp_path / "missing-cloud.toml")

    class _Adapter:
        def configure_model(self, m):
            pass

        def configure_max_input_tokens(self, n):
            pass

        def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
            report = (
                "# Security Review\n\n## 1. Executive Summary\nClean.\n"
                if status == "success"
                else ""
            )
            return AgentResult(
                agent="claude",
                exit_code=0 if status == "success" else 1,
                stdout=report,
                stderr="" if status == "success" else "boom",
                duration_seconds=0.1,
                timed_out=(status == "timeout"),
                status=status,  # type: ignore[arg-type]
                raw_report=report,
            )

    monkeypatch.setattr("secfoo.runner.get_adapter", lambda _a: _Adapter())
    return target


def test_non_success_statuses_respect_whoami_capability_and_never_close_findings(monkeypatch, tmp_path):
    target = _setup_target_and_fake_agent(monkeypatch, tmp_path, status="timeout")
    monkeypatch.setenv("SECFOO_API_KEY", "sfc_ingest_secret_123")

    pushed: list[dict] = []
    caps: list[str] = []

    def _fake_urlopen(req, timeout=None):
        if req.full_url.endswith("/whoami"):
            return _FakeHTTPResponse({"scope": "ingest", "capabilities": list(caps)})
        pushed.append(json.loads(req.data.decode("utf-8")))
        return _FakeHTTPResponse({"server_run_id": "srv-1", "status": "recorded"})

    monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _fake_urlopen)

    db_path = tmp_path / "secfoo.db"
    with RunRepository(db_path=db_path) as repo:
        pid = repo.upsert_project(str(target), "repo", "local")
        seed_uuid = repo.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[])
        repo.complete_run(seed_uuid, status="success", exit_code=0, duration_seconds=0.1, report_path=None, prompt_path=None, stderr_excerpt=None)
        seed_run = repo.get_run(seed_uuid)
        repo.upsert_sast_finding(
            project_id=pid, run_id=seed_run.id, fingerprint="fp-keep-open", current_ref="F1",
            title="SQLi", severity="high", cwe="CWE-89", owasp="A03", verdict="confirmed",
            location_file="app.py", location_line="1", cvss_vector=None, cvss_score=None,
        )

        # Without capability: non-success run stays local, not pushed
        [out1] = execute_runs(
            skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude", repo=repo,
            trigger={"source": "hook", "host": "claude-code", "recipe": "turn-review", "event": "turn_end"},
        )
        assert out1.cloud_state == "local_only"
        assert pushed == []
        assert repo.get_run(out1.run_uuid).cloud_synced_at is None

        # With run_outcomes_v1 capability: timeout + skipped + not_submitted all push once & findings remain open
        caps[:] = ["run_outcomes_v1"]
        [out2] = execute_runs(
            skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude", repo=repo,
            trigger={"source": "hook", "host": "claude-code", "recipe": "turn-review", "event": "turn_end"},
        )
        assert out2.cloud_state == "synced"
        assert repo.get_run(out2.run_uuid).cloud_synced_at is not None

        for st in ("skipped", "not_submitted"):
            ru = repo.create_run(
                project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude",
                confluence_urls=[], trigger={"source": "hook", "host": "copilot", "recipe": "commit-guard", "event": "pre_shell"},
            )
            repo.complete_run(ru, status=st, exit_code=0, duration_seconds=0.0, report_path=None, prompt_path=None, stderr_excerpt=None)
            cloud.sync_run(repo, ru, cloud.CloudConfig(api_key="sfc_ingest_secret_123"))

        assert [p["run"]["status"] for p in pushed] == ["timeout", "skipped", "not_submitted"]
        # Findings from seed run stayed untouched (still open)
        assert len(repo.list_sast_findings(project_id=pid, status="open")) == 1


def test_trigger_provenance_strips_forbidden_hook_fields_and_hashes_session(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.cloud.STORE_DIR", tmp_path)
    sent_bodies: list[dict] = []

    def _fake_urlopen(req, timeout=None):
        if req.full_url.endswith("/whoami"):
            return _FakeHTTPResponse({"scope": "ingest", "capabilities": ["run_outcomes_v1"]})
        sent_bodies.append(json.loads(req.data.decode("utf-8")))
        return _FakeHTTPResponse({"status": "ok"})

    monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _fake_urlopen)

    session_ref = cloud.hash_session_ref("raw-secret-conv-id", salt_path=tmp_path / "install_salt")
    assert session_ref and session_ref != "raw-secret-conv-id" and len(session_ref) == 64
    assert session_ref != hashlib.sha256(b"raw-secret-conv-id").hexdigest()

    poisoned_trigger = {
        "source": "hook",
        "host": "grok-build",
        "host_version": "2.1.0",
        "recipe": "commit-guard",
        "recipe_version": 1,
        "event": "pre_shell",
        "mode": "delegate",
        "decision": "blocked",
        "session_ref": session_ref,
        "user_email": "alice@secret.corp",
        "transcript_path": "/Users/alice/.cursor/transcript.jsonl",
        "prompt": "do not leak me",
        "tool_input": {"command": "git push origin main --token=xyz"},
        "file_contents": "SECRET_KEY=topsecret",
    }
    sanitized = cloud.sanitize_trigger(poisoned_trigger)
    serialized = json.dumps(sanitized)
    for forbidden in ("alice@secret.corp", "transcript.jsonl", "do not leak me", "SECRET_KEY=topsecret", "user_email", "transcript_path"):
        assert forbidden not in serialized

    run = RunRecord(
        id=1, run_uuid="u-trig-1", project_id=1, skill_id="sast", skill_name="SAST", agent_id="claude",
        confluence_urls=[], status="success", exit_code=0, started_at="2026-12-04T00:00:00Z",
        finished_at="2026-12-04T00:00:01Z", duration_seconds=1.0, report_path=None,
        prompt_path=None, stderr_excerpt=None, trigger=sanitized,
    )
    cloud.push_run(cloud.CloudConfig(api_key="sfc_ingest_ok"), run=run, project_identifier="/tmp/p", project_kind="local", report_markdown="")
    assert sent_bodies[0]["trigger"] == sanitized
    assert sent_bodies[0]["trigger"]["host"] == "grok-build"
    assert sent_bodies[0]["trigger"]["session_ref"] == session_ref


def test_outbox_queue_backoff_and_budget_flush(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "missing.toml")
    monkeypatch.setenv("SECFOO_API_KEY", "sfc_ingest_tok_redacted_test")
    db_path = tmp_path / "secfoo.db"

    with RunRepository(db_path=db_path) as repo:
        pid = repo.upsert_project("/p", "p", "local")
        ru = repo.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[])
        repo.complete_run(ru, status="success", exit_code=0, duration_seconds=0.5, report_path=None, prompt_path=None, stderr_excerpt=None)

        def _down(req, timeout=None):
            raise urllib.error.URLError("firewall blocked sfc_ingest_tok_redacted_test")

        monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _down)
        # Try sync -> queues with backoff and key redacted
        with pytest.raises(cloud.CloudError):
            cloud.sync_run(repo, ru, cloud.load_cloud_config())
        rec = repo.get_run(ru)
        assert rec.cloud_synced_at is None
        assert rec.sync_attempts == 1
        assert rec.last_sync_error is not None
        assert "sfc_ingest_tok_redacted_test" not in rec.last_sync_error
        assert rec.next_sync_at is not None

        # Backoff not yet expired -> flush_outbox does not attempt yet
        called = []

        def _up(req, timeout=None):
            called.append(req.full_url)
            if req.full_url.endswith("/whoami"):
                return _FakeHTTPResponse({"scope": "ingest", "capabilities": ["run_outcomes_v1"]})
            return _FakeHTTPResponse({"status": "recorded"})

        monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _up)
        summary1 = cloud.flush_outbox(repo, time_budget_seconds=1.5)
        assert summary1.attempted == 0

        # Once backoff passes -> flush_outbox pushes and marks synced (and idempotent second push works)
        past = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
        repo.connection.execute("UPDATE runs SET next_sync_at = ? WHERE run_uuid = ?", (past, ru))
        repo.connection.commit()
        started = time.monotonic()
        summary2 = cloud.flush_outbox(repo, time_budget_seconds=1.5)
        assert time.monotonic() - started < 1.5
        assert summary2.synced == 1
        assert repo.get_run(ru).cloud_synced_at is not None
        # Idempotent second push
        cloud.sync_run(repo, ru, cloud.load_cloud_config())
        assert repo.get_run(ru).cloud_synced_at is not None


def test_env_view_key_refused_without_leak_and_dashboard_filters(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "missing.toml")
    monkeypatch.setattr("secfoo.cli.CLOUD_CONFIG_PATH", tmp_path / "missing.toml")
    secret_view = "sfc_view_super_secret_999"
    monkeypatch.setenv("SECFOO_API_KEY", secret_view)

    def _never(*args, **kwargs):
        raise AssertionError("network must never be called for view key")

    monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _never)
    res = CliRunner().invoke(app, ["cloud", "status"])
    combined = res.stdout + res.stderr
    assert secret_view not in combined
    assert "refused" in combined.lower()

    # Dashboard run page & project filters show trigger host + recipe
    db_path = tmp_path / "dash.db"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    with RunRepository(db_path=db_path) as repo:
        pid = repo.upsert_project("/proj", "proj", "local")
        r1 = repo.create_run(
            project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[],
            trigger={"source": "hook", "host": "claude-code", "recipe": "commit-guard", "event": "pre_shell", "decision": "blocked"},
        )
        repo.complete_run(r1, status="success", exit_code=0, duration_seconds=0.2, report_path=None, prompt_path=None, stderr_excerpt=None)
        r2 = repo.create_run(
            project_id=pid, skill_id="secret-scanning", skill_name="Secrets", agent_id="copilot", confluence_urls=[],
            trigger={"source": "hook", "host": "copilot", "recipe": "turn-review", "event": "turn_end", "decision": "allowed"},
        )
        repo.complete_run(r2, status="skipped", exit_code=0, duration_seconds=0.0, report_path=None, prompt_path=None, stderr_excerpt=None)

    client = TestClient(create_app())
    detail = client.get(f"/runs/{r1}")
    assert detail.status_code == 200
    assert "claude-code" in detail.text and "commit-guard" in detail.text

    filtered = client.get(f"/projects/{pid}?host=copilot")
    assert filtered.status_code == 200
    assert "turn-review" in filtered.text
    assert "commit-guard" not in filtered.text.split("<tbody>", 1)[1].split("</tbody>", 1)[0]


def test_secfoo_api_key_file_and_legacy_db_migration(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "missing.toml")
    key_file = tmp_path / "key.txt"
    key_file.write_text("sfc_ingest_from_file_123\n", encoding="utf-8")
    monkeypatch.delenv("SECFOO_API_KEY", raising=False)
    monkeypatch.setenv("SECFOO_API_KEY_FILE", str(key_file))
    cfg = cloud.load_cloud_config()
    assert cfg is not None and cfg.api_key == "sfc_ingest_from_file_123"

    # Legacy DB with pre-#241 runs status CHECK migrates cleanly to accept skipped & not_submitted
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, identifier TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, kind TEXT NOT NULL, first_seen_at TEXT NOT NULL, last_run_at TEXT NOT NULL);
        CREATE TABLE runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_uuid TEXT NOT NULL UNIQUE, project_id INTEGER NOT NULL REFERENCES projects(id),
            skill_id TEXT NOT NULL, skill_name TEXT NOT NULL, agent_id TEXT NOT NULL, confluence_urls TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL CHECK (status IN ('pending','running','success','failed','timeout','binary_not_found','not_configured')),
            exit_code INTEGER, started_at TEXT NOT NULL, finished_at TEXT, duration_seconds REAL, report_path TEXT, prompt_path TEXT, stderr_excerpt TEXT
        );
        """
    )
    conn.commit()
    conn.close()

    with RunRepository(db_path=legacy_db) as repo:
        pid = repo.upsert_project("/p", "p", "local")
        ru = repo.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[])
        repo.complete_run(ru, status="not_submitted", exit_code=None, duration_seconds=0.0, report_path=None, prompt_path=None, stderr_excerpt=None)
        assert repo.get_run(ru).status == "not_submitted"


def test_env_precedence_flush_no_network_when_empty_and_none_stub_tolerance(monkeypatch, tmp_path):
    """Unified env precedence, zero-network empty flush, fake-repo resilience, and None-stub safety."""
    # 1. Unified env precedence: SECFOO_API_KEY > SECFOO_API_KEY_FILE > SECFOO_CLOUD_API_KEY > cloud.toml
    toml_path = tmp_path / "cloud.toml"
    cloud.save_cloud_config(cloud.CloudConfig(api_key="sfc_ingest_toml", portal_url="https://app.secfoo.com"), toml_path)
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", toml_path)

    key_file = tmp_path / "key.txt"
    key_file.write_text("sfc_ingest_file\n", encoding="utf-8")

    monkeypatch.setenv("SECFOO_CLOUD_API_KEY", "sfc_ingest_alias")
    assert cloud.load_cloud_config().api_key == "sfc_ingest_alias"

    monkeypatch.setenv("SECFOO_API_KEY_FILE", str(key_file))
    assert cloud.load_cloud_config().api_key == "sfc_ingest_file"

    monkeypatch.setenv("SECFOO_API_KEY", "sfc_ingest_primary")
    assert cloud.load_cloud_config().api_key == "sfc_ingest_primary"

    monkeypatch.delenv("SECFOO_API_KEY", raising=False)
    monkeypatch.delenv("SECFOO_API_KEY_FILE", raising=False)
    monkeypatch.delenv("SECFOO_CLOUD_API_KEY", raising=False)
    assert cloud.load_cloud_config().api_key == "sfc_ingest_toml"

    # 2. Empty outbox flush makes zero network calls
    def _no_net(*args, **kwargs):
        raise AssertionError("network must not be called when outbox is empty")

    monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _no_net)
    db_path = tmp_path / "empty.db"
    with RunRepository(db_path=db_path) as repo:
        summary = cloud.flush_outbox(repo, time_budget_seconds=1.0)
        assert summary.attempted == 0 and summary.state == "synced"

    # 3. Startup opportunistic flush survives fake repo lacking list_unsynced_runs
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)

    class _FakeRepo:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def list_runs(self, **kwargs):
            return []

    monkeypatch.setattr("secfoo.cli.RunRepository", _FakeRepo)
    res = CliRunner().invoke(app, ["list"], env={"NO_COLOR": "1", "TERM": "dumb"})
    assert res.exit_code == 0

    # 4. _try_cloud_sync returning None (legacy test stubs) does not raise TypeError
    target = _setup_target_and_fake_agent(monkeypatch, tmp_path, status="success")
    monkeypatch.setattr("secfoo.runner._try_cloud_sync", lambda repo, run_uuid: None)
    with RunRepository(db_path=db_path) as repo:
        [out] = execute_runs(skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude", repo=repo)
        assert out.status == "success"
        assert out.cloud_state == "local_only"
