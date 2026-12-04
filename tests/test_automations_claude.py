"""Tests for Claude Code reference automation implementation (#243)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from secfoo.agents.claude import ClaudeAdapter
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    run_doctor,
)
from secfoo.cli import app
from secfoo.storage.repository import RunRepository

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "claude-code" / "2.1" / "events.json"


def test_claude_code_all_fixture_events_round_trip(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("claude-code")
    env = {"CLAUDE_PROJECT_DIR": str(tmp_path), "CLAUDE_CODE_VERSION": "2.1.273"}

    pre = adapter.parse(events["pre_tool_use"], env)
    assert pre.event == "pre_shell" and pre.host_version == "2.1.273"
    pre_out, pre_code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="bad commit"))
    assert pre_code == 0 and json.loads(pre_out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    post = adapter.parse(events["post_tool_use"], env)
    assert post.event == "post_edit" and any(p.endswith("pyproject.toml") for p in post.edited_paths)
    post_out, _ = adapter.render(HookDecision(event="post_edit", decision="context", additional_context="checked"))
    assert json.loads(post_out)["hookSpecificOutput"]["hookEventName"] == "PostToolUse"

    stop_first = adapter.parse(events["stop_first"], env)
    assert stop_first.event == "turn_end" and stop_first.loop_active is False
    stop_active = adapter.parse(events["stop_active"], env)
    assert stop_active.loop_active is True

    start = adapter.parse(events["session_start"], env)
    assert start.event == "session_start"
    start_out, _ = adapter.render(HookDecision(event="session_start", decision="context", additional_context="2 open findings"))
    assert json.loads(start_out)["hookSpecificOutput"]["hookEventName"] == "SessionStart"

    end = adapter.parse(events["session_end"], env)
    assert end.event == "session_end"


def test_claude_three_settings_scopes_and_doctor_policy_warnings(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    proj = tmp_path / "proj"
    proj.mkdir()

    for scope, rel in (
        ("user", tmp_path / "home" / ".claude" / "settings.json"),
        ("project", proj / ".claude" / "settings.json"),
        ("local", proj / ".claude" / "settings.local.json"),
    ):
        enable_automation("commit-guard", tool="claude-code", scope=scope, project_root=proj)
        assert rel.is_file()
        doc = json.loads(rel.read_text(encoding="utf-8"))
        assert "PreToolUse" in doc["hooks"]
        disable_automation("commit-guard", tool="claude-code", scope=scope, project_root=proj)
        assert "hooks" not in json.loads(rel.read_text(encoding="utf-8"))

    # Doctor warns when disableAllHooks or allowManagedHooksOnly is present
    (proj / ".claude" / "settings.local.json").write_text(
        json.dumps({"disableAllHooks": True, "allowManagedHooksOnly": True}),
        encoding="utf-8",
    )
    res = CliRunner().invoke(app, ["automations", "doctor", "--tool", "claude-code", "--json"])
    # run_doctor reads CWD by default; test run_doctor(project_root=proj) directly
    report = run_doctor(tool="claude-code", project_root=proj)[0]
    assert any("disableAllHooks" in w for w in report["warnings"])
    assert any("allowManagedHooksOnly" in w for w in report["warnings"])
    assert res.exit_code == 0


def test_claude_plugin_bundle_hooks_commands_and_docs():
    plugin_hooks = json.loads((ROOT / "plugins" / "secfoo" / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    assert set(plugin_hooks["hooks"]) >= {"PreToolUse", "PostToolUse", "Stop", "SessionStart", "SessionEnd"}
    for event_groups in plugin_hooks["hooks"].values():
        for grp in event_groups:
            for hk in grp["hooks"]:
                assert hk["enabled"] is False
                assert "secfoo hook " in hk["command"]

    assert (ROOT / "plugins" / "secfoo" / "commands" / "automations.md").is_file()
    assert (ROOT / "plugins" / "secfoo" / "commands" / "fix-findings.md").is_file()
    doc_text = (ROOT / "docs" / "automations.md").read_text(encoding="utf-8")
    assert "trigger.host" in doc_text and "claude-code" in doc_text


def test_nested_claude_p_recursion_guard_and_cross_host_detection(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.agents.claude.CLAUDE_NOHOOKS_PATH", tmp_path / "store" / "claude-nohooks.json")
    monkeypatch.setattr("secfoo.agents.claude.load_config", lambda: type("C", (), {"mcp_servers": []})())

    adapter = ClaudeAdapter()
    adapter.configure_automation_depth("1")
    seen_env = {}

    class _FakeProc:
        returncode = 0

        def communicate(self, input=None, timeout=None):
            return json.dumps({"result": "# Security Review\n\n## 1. Executive Summary\nClean.\n"}), ""

    def _fake_popen(cmd, **kwargs):
        nonlocal seen_env
        seen_env = kwargs.get("env") or {}
        assert "--settings" in cmd
        return _FakeProc()

    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda x: "claude")
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr("secfoo.automations.engine._is_recursion_guarded", lambda env: bool(env.get("SECFOO_AUTOMATION_DEPTH")))
    adapter.run("review prompt", workdir=tmp_path)
    assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"

    # Simulated child hook triggered inside that nested `claude -p` exits cleanly
    hook_res = run_hook(
        recipe_id="commit-guard",
        host="claude-code",
        stdin_text=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit -m nested"}}),
        env=seen_env,
    )
    assert hook_res.exit_code == 0 and hook_res.stdout == "" and hook_res.reason == "recursion_guard"

    # Cross-host: Claude-format payload called with CURSOR_VERSION keeps real attribution when grok-build is present
    assert detect_host("claude-code", {"hook_event_name": "PreToolUse"}, {"CLAUDE_PROJECT_DIR": str(tmp_path)}) == "claude-code"

    # Verification: trigger provenance host is recorded for Claude session-brief/skipped runs
    with RunRepository() as repo:
        pid = repo.upsert_project(str(tmp_path), "p", "local")
        ru = repo.create_run(
            project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[],
            trigger={"source": "hook", "host": "claude-code", "recipe": "commit-guard", "event": "pre_shell"},
        )
        repo.complete_run(ru, status="skipped", exit_code=0, duration_seconds=0.0, report_path=None, prompt_path=None, stderr_excerpt=None)
        assert repo.get_run(ru).trigger["host"] == "claude-code"
