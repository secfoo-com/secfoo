"""Tests for Devin Local (and legacy Windsurf) hook adapter and config (#248)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import disable_recipe, doctor_automations, enable_recipe

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "devin"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_devin_parse_local_and_legacy_windsurf() -> None:
    pre = parse_for_host("devin", _load("pre_tool_use.json"), {"DEVIN_VERSION": "1.0.0"})
    assert pre.event == "pre_shell"
    assert pre.command == "git commit -m 'wip'"
    assert pre.host_version == "1.0.0"

    post = parse_for_host("devin", _load("post_tool_use.json"), {"DEVIN_PROJECT_DIR": "/ws"})
    assert post.event == "post_edit"
    assert post.edited_paths == ("src/app.py",)
    assert post.workspace_roots == ("/ws", "/repo")

    stop = parse_for_host("devin", _load("stop.json"), {})
    assert stop.event == "stop"

    legacy = parse_for_host("devin", _load("windsurf_legacy_pre_run.json"), {"WINDSURF_VERSION": "1.12.0"})
    assert legacy.event == "pre_shell"
    assert legacy.command == "npm test"
    assert legacy.session_id == "windsurf-traj-1"


def test_devin_render_exit_2_and_stop_block() -> None:
    out_deny, rc = render_for_host("devin", HookResult(event="pre_shell", decision="deny", reason="blocked cmd"))
    assert rc == 2
    assert out_deny == "blocked cmd"

    out_stop, rc = render_for_host("devin", HookResult(event="stop", decision="deny", reason="open findings"))
    assert rc == 0
    assert json.loads(out_stop) == {"decision": "block", "reason": "open findings"}

    out_ctx, rc = render_for_host("devin", HookResult(event="session_start", decision="allow", message="2 findings"))
    assert rc == 0
    assert json.loads(out_ctx) == {"additionalContext": "2 findings"}


def test_devin_enable_writes_hooks_v1_json_and_dedups_claude(tmp_path: Path) -> None:
    change = enable_recipe("commit-guard", host="devin", project_dir=tmp_path)
    cfg_path = tmp_path / ".devin" / "hooks.v1.json"
    assert change.config_path == cfg_path
    assert change.action == "enabled"

    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "PreToolUse" in data
    assert data["PreToolUse"][0]["hooks"][0]["timeout"] >= 150

    # Double-firing guard: if .claude/settings.json covers commit-guard, devin skips
    enable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    dedup = enable_recipe("commit-guard", host="devin", project_dir=tmp_path)
    assert dedup.action == "covered_by_claude"


def test_devin_doctor_flags_missing_timeout(tmp_path: Path) -> None:
    devin_dir = tmp_path / ".devin"
    devin_dir.mkdir()
    (devin_dir / "hooks.v1.json").write_text(
        json.dumps({"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "secfoo hook"}]}]}),
        encoding="utf-8",
    )
    issues = doctor_automations(tmp_path)
    assert any("timeout" in issue and "Restricted Mode" in issue for issue in issues)


@pytest.mark.parametrize("scope", ["project", "user"])
def test_devin_disable_removes_the_hook_enable_wrote(tmp_path: Path, scope: str) -> None:
    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir()
    enabled = enable_recipe("commit-guard", host="devin", project_dir=project, scope=scope, home_dir=home)
    disabled = disable_recipe("commit-guard", host="devin", project_dir=project, scope=scope, home_dir=home)
    assert disabled.config_path == enabled.config_path
    assert disabled.action == "disabled"
    assert "secfoo hook" not in enabled.config_path.read_text(encoding="utf-8")
