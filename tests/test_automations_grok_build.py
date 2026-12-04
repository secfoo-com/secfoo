"""Tests for Grok Build (formerly Cursor) automation adapter & redaction (#244)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo import cloud
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    list_enabled_recipes,
)
from secfoo.runner import RunOutcome
from secfoo.storage.repository import RunRepository

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "grok-build" / "2.x" / "events.json"


def test_grok_build_fixtures_cross_host_detection_and_render(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("grok-build")
    # Even when CLAUDE_PROJECT_DIR is set alongside CURSOR_VERSION, Grok Build wins!
    env = {"CURSOR_VERSION": "2.1.0", "CLAUDE_PROJECT_DIR": str(tmp_path)}
    assert detect_host("claude-code", events["beforeShellExecution"], env) == "grok-build"

    pre = adapter.parse(events["beforeShellExecution"], env)
    assert pre.event == "pre_shell" and pre.command == 'git commit -m "feat: checkout"'
    deny_out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", user_message="Blocked", agent_message="Fix SQLi"))
    assert code == 0 and json.loads(deny_out)["permission"] == "deny"

    stop_ok = adapter.parse(events["stop_completed"], env)
    assert stop_ok.turn_status == "completed" and stop_ok.loop_active is False
    follow_out, _ = adapter.render(HookDecision(event="turn_end", decision="followup", agent_message="Fix app.py:12"))
    assert "followup_message" in json.loads(follow_out)
    assert adapter.parse(events["stop_loop_capped"], env).loop_count == 5


def test_user_email_and_transcript_path_never_reach_run_or_cloud_payload(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "-C", str(repo_dir), "init"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@e.com"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "T"], capture_output=True, check=True)
    (repo_dir / "x.py").write_text("KEY='123'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "x.py"], capture_output=True, check=True)

    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    payload = dict(events["beforeShellExecution"], workspace_roots=[str(repo_dir)])

    captured_upload: list[dict] = []

    class _Resp:
        def __init__(self, body):
            self._b = json.dumps(body).encode()

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=None):
        if req.full_url.endswith("/whoami"):
            return _Resp({"scope": "ingest", "capabilities": ["run_outcomes_v1"]})
        captured_upload.append(json.loads(req.data.decode()))
        return _Resp({"status": "ok"})

    monkeypatch.setattr("secfoo.cloud.urllib.request.urlopen", _fake_urlopen)
    monkeypatch.setenv("SECFOO_API_KEY", "sfc_ingest_grok_test")

    def _fake_runner(**kwargs):
        with RunRepository() as repo:
            pid = repo.upsert_project(str(repo_dir), "repo", "local")
            ru = repo.create_run(project_id=pid, skill_id="secret-scanning", skill_name="Secrets", agent_id="agent", confluence_urls=[], trigger=kwargs["trigger"])
            repo.complete_run(ru, status="success", exit_code=0, duration_seconds=0.1, report_path=None, prompt_path=None, stderr_excerpt=None, high_count=1)
        return [RunOutcome(run_uuid=ru, skill_id="secret-scanning", skill_name="Secrets", agent_id="agent", status="success", exit_code=0, duration_seconds=0.1, report_path=None, high_count=1)]

    out = run_hook(
        recipe_id="commit-guard",
        host="claude-code",
        stdin_text=json.dumps(payload),
        env={"CURSOR_VERSION": "2.1.0", "CLAUDE_PROJECT_DIR": str(repo_dir)},
        cwd=repo_dir,
        runner_fn=_fake_runner,
    )
    assert out.host == "grok-build"
    with RunRepository() as repo:
        rec = repo.get_run(out.run_uuids[0])
        assert rec.trigger["host"] == "grok-build"
        cloud.sync_run(repo, rec.run_uuid, cloud.CloudConfig(api_key="sfc_ingest_grok_test"))
        serialized = json.dumps(rec.trigger) + json.dumps(captured_upload)
        assert "developer@sensitive.example" not in serialized
        assert "transcript_path" not in serialized
        assert "conv-grok-999.jsonl" not in serialized


def test_enable_disable_cursor_hooks_json_never_sets_fail_closed(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    enable_automation("commit-guard", tool="grok-build", scope="project", project_root=proj)
    enable_automation("turn-review", tool="grok-build", scope="project", project_root=proj)
    cfg = json.loads((proj / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    assert cfg["version"] == 1
    assert cfg["hooks"]["stop"][0]["loop_limit"] == 2
    assert "failClosed" not in json.dumps(cfg)
    assert list_enabled_recipes("grok-build", project_root=proj) == {"commit-guard", "turn-review"}
    disable_automation("commit-guard", tool="grok-build", scope="project", project_root=proj)
    assert list_enabled_recipes("grok-build", project_root=proj) == {"turn-review"}
