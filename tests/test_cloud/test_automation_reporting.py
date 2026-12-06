"""Tests for automation reporting, trigger provenance, outcomes, outbox, and env keys (#241)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from secfoo import cloud
from secfoo.runner import _try_cloud_sync
from secfoo.storage.repository import RunRepository


def _create_terminal_run(
    repo: RunRepository,
    *,
    pid: int,
    status: str,
    trigger: dict[str, object] | None = None,
) -> str:
    run_uuid = repo.create_run(
        project_id=pid,
        skill_id="sast",
        skill_name="SAST",
        agent_id="claude",
        confluence_urls=[],
        trigger=trigger,
    )
    repo.complete_run(
        run_uuid,
        status=status,
        exit_code=0 if status == "success" else 1,
        duration_seconds=1.2,
        report_path=None,
        prompt_path=None,
        stderr_excerpt=None,
    )
    return run_uuid


def test_trigger_sanitization_strips_forbidden_fields_and_hashes_session(tmp_path: Path):
    salt_path = tmp_path / "salt"
    raw = {
        "source": "hook",
        "host": "grok-build",
        "host_version": "1.2.3",
        "recipe": "commit-guard",
        "recipe_version": 1,
        "event": "pre_shell",
        "mode": "delegate",
        "decision": "blocked",
        "session_id": "raw-secret-session-999",
        "user_email": "alice@example.com",
        "transcript_path": "/home/alice/.claude/transcript.jsonl",
        "prompt": "do not leak me",
        "tool_input": {"command": "git commit"},
    }
    cleaned = cloud.sanitize_trigger(raw, salt_path=salt_path)
    assert cleaned is not None
    assert cleaned["host"] == "grok-build"
    assert cleaned["recipe"] == "commit-guard"
    assert "session_ref" in cleaned
    serialized = json.dumps(cleaned)
    for forbidden in (
        "raw-secret-session-999",
        "alice@example.com",
        "transcript",
        "do not leak me",
        "tool_input",
    ):
        assert forbidden not in serialized


def test_outcomes_gated_on_portal_capability_and_findings_untouched(tmp_path: Path):
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "api", "github")
        # Create an open SAST finding that must NEVER be closed by a failed/skipped run
        ok_uuid = _create_terminal_run(repo, pid=pid, status="success")
        ok_run = repo.get_run(ok_uuid)
        assert ok_run is not None
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="sca:requests:1",
            run_id=ok_run.id,
            current_ref="H1",
            package="requests",
            severity="high",
        )
        repo.mark_run_synced(ok_uuid)

        fail_uuid = _create_terminal_run(
            repo,
            pid=pid,
            status="failed",
            trigger={"source": "hook", "host": "claude-code", "recipe": "commit-guard"},
        )
        skip_uuid = _create_terminal_run(repo, pid=pid, status="skipped")

        cfg = cloud.CloudConfig(api_key="sfc_ingest_test123", portal_url="https://app.secfoo.com")
        pushed_payloads: list[dict] = []

        # 1. Without run_outcomes_v1 capability -> non-success runs stay local
        def fake_request_no_cap(url: str, *, api_key: str, payload: dict | None = None, timeout: float | None = None) -> dict:
            if url.endswith("/api/v1/whoami"):
                return {"scope": "ingest", "capabilities": []}
            pushed_payloads.append(payload or {})
            return {"ok": True}

        with patch.object(cloud, "_request", side_effect=fake_request_no_cap), pytest.raises(
            cloud.CloudError, match="run_outcomes_v1"
        ):
            cloud.sync_run(repo, fail_uuid, cfg)
        assert pushed_payloads == []

        # 2. With run_outcomes_v1 capability -> failed & skipped push cleanly with trigger
        def fake_request_with_cap(url: str, *, api_key: str, payload: dict | None = None, timeout: float | None = None) -> dict:
            if url.endswith("/api/v1/whoami"):
                return {"scope": "ingest", "capabilities": ["run_outcomes_v1"]}
            pushed_payloads.append(payload or {})
            return {"ok": True}

        with patch.object(cloud, "_request", side_effect=fake_request_with_cap):
            cloud.sync_run(repo, fail_uuid, cfg)
            cloud.sync_run(repo, skip_uuid, cfg)
            # Idempotent replay by client_run_uuid
            cloud.sync_run(repo, fail_uuid, cfg)

        assert [p["run"]["status"] for p in pushed_payloads] == ["failed", "skipped", "failed"]
        assert pushed_payloads[0]["run"]["trigger"]["host"] == "claude-code"

        # Findings lifecycle must still be open
        open_findings = repo.list_sca_findings(project_id=pid, status="open")
        assert len(open_findings) == 1


def test_outbox_retry_backoff_redaction_env_key_and_local_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
):
    for k in ("SECFOO_CLOUD_API_KEY", "SECFOO_API_KEY", "SECFOO_API_KEY_FILE", "SECFOO_CLOUD_PORTAL_URL", "SECFOO_SERVER"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(cloud, "CLOUD_CONFIG_PATH", tmp_path / "missing-cloud.toml")

    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "api", "github")
        run_uuid = _create_terminal_run(repo, pid=pid, status="success")

        # 1. Local mode (no key) -> makes zero network calls
        with patch.object(cloud, "_request") as req_mock:
            sync_state = _try_cloud_sync(repo, run_uuid)
            assert sync_state["state"] == "local_only"
            assert req_mock.call_count == 0

        # 2. View key in SECFOO_API_KEY -> refused, key never leaked
        view_key = "sfc_view_secret_view_token_999"
        monkeypatch.setenv("SECFOO_API_KEY", view_key)
        res_view = _try_cloud_sync(repo, run_uuid)
        assert res_view["state"] == "refused"
        captured = capsys.readouterr()
        assert view_key not in captured.out + captured.err

        # 3. Ingest key in SECFOO_API_KEY -> outage queues with redacted error, then outbox flushes
        ingest_key = "sfc_ingest_secret_ingest_token_777"
        monkeypatch.setenv("SECFOO_API_KEY", ingest_key)
        with patch.object(cloud, "_request", side_effect=cloud.CloudError(f"network blocked with {ingest_key}")):
            res_queued = _try_cloud_sync(repo, run_uuid)
        assert res_queued["state"] == "queued"
        assert ingest_key not in (res_queued["error"] or "")

        row = repo.get_run(run_uuid)
        assert row is not None and row.sync_attempts == 1
        assert row.last_sync_error is not None and ingest_key not in row.last_sync_error
        assert row.next_sync_at is not None

        # Backoff respected -> flush_outbox skips while next_sync_at is in the future
        synced_0, _ = cloud.flush_outbox(repo)
        assert synced_0 == 0

        # Force next_sync_at into the past -> flush_outbox pushes within budget
        repo._conn.execute("UPDATE runs SET next_sync_at = '2020-01-01T00:00:00Z' WHERE run_uuid = ?", (run_uuid,))
        repo._conn.commit()
        started = time.monotonic()
        with patch.object(
            cloud,
            "_request",
            side_effect=lambda url, **kw: {"scope": "ingest", "capabilities": ["run_outcomes_v1"]}
            if url.endswith("/api/v1/whoami")
            else {"ok": True},
        ):
            synced_1, failed_1 = cloud.flush_outbox(repo, time_budget_seconds=1.5)
        assert time.monotonic() - started < 1.5
        assert (synced_1, failed_1) == (1, 0)
        assert repo.get_run(run_uuid).cloud_synced_at is not None


def test_execute_runs_flushes_outbox_and_sets_cli_trigger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from secfoo import runner as runner_mod
    from secfoo.agents.base import AgentResult

    flushed: list[int] = []
    monkeypatch.setattr(cloud, "flush_outbox", lambda _repo: flushed.append(1) or (0, 0))
    monkeypatch.setattr(runner_mod, "_try_cloud_sync", lambda _repo, _uid: {"state": "local_only", "error": None})
    monkeypatch.setattr(runner_mod, "ensure_store_dirs", lambda: None)

    class _FakeAdapter:
        def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
            return AgentResult(
                agent="claude",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=0.1,
                timed_out=False,
                status="success",
                raw_report="# Summary\n\n**Overall risk rating:** Low\n\nNo findings.\n",
            )

    monkeypatch.setattr(runner_mod, "get_adapter", lambda _name: _FakeAdapter())
    target = tmp_path / "app"
    target.mkdir()
    (target / "main.py").write_text("print('hi')\n", encoding="utf-8")

    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        outcomes = runner_mod.execute_runs(
            skill_ids=["sast"],
            target=str(target),
            confluence_urls=[],
            agent_id="claude",
            repo=repo,
        )
        assert flushed == [1]
        rec = repo.get_run(outcomes[0].run_uuid)
        assert rec is not None and rec.trigger == {"source": "cli", "event": "manual"}


def _ingest_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for k in ("SECFOO_CLOUD_API_KEY", "SECFOO_API_KEY", "SECFOO_API_KEY_FILE", "SECFOO_CLOUD_PORTAL_URL", "SECFOO_SERVER"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(cloud, "CLOUD_CONFIG_PATH", tmp_path / "missing-cloud.toml")
    monkeypatch.setenv("SECFOO_API_KEY", "sfc_ingest_outbox_token_123")


def test_outbox_never_uploads_runs_that_were_never_attempted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # A run recorded before `secfoo cloud login` (or while logged out) was never
    # pushed; the automatic outbox must leave it for an explicit `secfoo cloud sync`.
    _ingest_env(tmp_path, monkeypatch)
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "api", "github")
        run_uuid = _create_terminal_run(repo, pid=pid, status="success")
        assert repo.get_run(run_uuid).sync_attempts == 0

        with patch.object(cloud, "_request") as req_mock:
            assert cloud.flush_outbox(repo) == (0, 0)
        assert req_mock.call_count == 0
        assert repo.get_run(run_uuid).cloud_synced_at is None
        # The explicit path still sees it.
        assert [r.run_uuid for r in repo.list_unsynced_runs()] == [run_uuid]


def test_outbox_caps_each_request_timeout_by_the_remaining_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # A hung portal must not stall `secfoo run` for REQUEST_TIMEOUT_SECONDS:
    # every socket timeout the outbox uses has to fit in its wall-clock budget.
    _ingest_env(tmp_path, monkeypatch)
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/api", "api", "github")
        run_uuid = _create_terminal_run(repo, pid=pid, status="success")
        repo.record_sync_failure(run_uuid, "portal unreachable", backoff_seconds=0)
        repo._conn.execute("UPDATE runs SET next_sync_at = '2020-01-01T00:00:00Z' WHERE run_uuid = ?", (run_uuid,))
        repo._conn.commit()

        timeouts: list[float | None] = []

        def fake_request(url: str, **kw):
            timeouts.append(kw.get("timeout"))
            if url.endswith("/api/v1/whoami"):
                return {"scope": "ingest", "capabilities": ["run_outcomes_v1"]}
            return {"ok": True}

        with patch.object(cloud, "_request", side_effect=fake_request):
            assert cloud.flush_outbox(repo, time_budget_seconds=1.0) == (1, 0)

    assert len(timeouts) == 2  # whoami + upload
    assert all(t is not None and 0 < t <= 1.0 for t in timeouts)
