"""Tests for Gemini CLI and Antigravity (agy) hook adapters and configs (#247)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import enable_recipe

GEMINI_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "gemini"
AGY_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "antigravity"


def _load(base: Path, name: str) -> dict:
    return json.loads((base / name).read_text(encoding="utf-8"))


def test_gemini_cli_parse_and_render() -> None:
    before = parse_for_host("gemini", _load(GEMINI_FIXTURES, "before_tool.json"), {"GEMINI_CLI_VERSION": "0.5.0"})
    assert before.event == "pre_shell"
    assert before.command == "git commit -m 'wip'"
    assert before.host_version == "0.5.0"

    after_tool = parse_for_host("gemini", _load(GEMINI_FIXTURES, "after_tool.json"), {})
    assert after_tool.event == "post_edit"
    assert after_tool.edited_paths == ("src/app.py",)

    after_agent = parse_for_host("gemini", _load(GEMINI_FIXTURES, "after_agent.json"), {})
    assert after_agent.event == "stop"
    assert after_agent.loop_active is True

    # AfterTool never returns deny (would hide tool output)
    out_after, rc = render_for_host("gemini", HookResult(event="post_edit", decision="deny", reason="secret found"))
    assert rc == 0
    assert json.loads(out_after) == {"decision": "allow", "additionalContext": "secret found"}

    out_deny, rc = render_for_host("gemini", HookResult(event="pre_shell", decision="deny", reason="blocked"))
    assert rc == 0
    assert json.loads(out_deny) == {"decision": "deny", "reason": "blocked"}

    out_ctx, rc = render_for_host("gemini", HookResult(event="session_start", decision="allow", message="2 findings"))
    assert rc == 0
    assert json.loads(out_ctx) == {"additionalContext": "2 findings"}


def test_antigravity_parse_and_render() -> None:
    pre = parse_for_host("agy", _load(AGY_FIXTURES, "pre_tool_use.json"), {"AGY_VERSION": "2.0.0"})
    assert pre.event == "pre_shell"
    assert pre.command == "git push --force"
    assert pre.host_version == "2.0.0"

    post = parse_for_host("antigravity", _load(AGY_FIXTURES, "post_tool_use.json"), {"AGY_PROJECT_DIR": "/ws"})
    assert post.event == "post_edit"
    assert post.edited_paths == ("src/config.py",)
    assert post.workspace_roots == ("/ws", "/repo")

    stop = parse_for_host("antigravity", _load(AGY_FIXTURES, "stop.json"), {})
    assert stop.event == "stop"
    assert stop.loop_active is True

    out_stop, rc = render_for_host("antigravity", HookResult(event="stop", decision="deny", reason="fix findings"))
    assert rc == 0
    assert json.loads(out_stop) == {"decision": "continue", "reason": "fix findings"}

    out_start, rc = render_for_host("agy", HookResult(event="session_start", decision="allow", message="1 high"))
    assert rc == 0
    payload = json.loads(out_start)
    assert payload["injectSteps"][0]["note"] == "1 high"


def test_enable_recipe_for_gemini_and_antigravity(tmp_path: Path) -> None:
    gem_change = enable_recipe("commit-guard", host="gemini", project_dir=tmp_path)
    assert gem_change.config_path == tmp_path / ".gemini" / "settings.json"
    gem_data = json.loads(gem_change.config_path.read_text(encoding="utf-8"))
    assert gem_data["hooks"]["BeforeTool"][0]["hooks"][0]["timeout"] >= 60000

    agy_change = enable_recipe("commit-guard", host="agy", project_dir=tmp_path)
    assert agy_change.config_path == tmp_path / ".agents" / "hooks.json"
    agy_data = json.loads(agy_change.config_path.read_text(encoding="utf-8"))
    assert agy_data["hooks"]["PreToolUse"][0]["enabled"] is True

    home = tmp_path / "home"
    user_agy = enable_recipe("commit-guard", host="antigravity", project_dir=tmp_path, scope="user", home_dir=home)
    assert user_agy.config_path == home / ".gemini" / "config" / "hooks.json"
    assert user_agy.config_path.exists()


def test_gemini_user_scope_writes_home_settings_without_explicit_home_dir(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    project = tmp_path / "proj"
    project.mkdir()
    change = enable_recipe("commit-guard", host="gemini", project_dir=project, scope="user", dry_run=True)
    assert change.config_path == tmp_path / "home" / ".gemini" / "settings.json"


@pytest.mark.parametrize("host", ["gemini", "antigravity", "agy"])
@pytest.mark.parametrize("scope", ["project", "user"])
def test_gemini_and_agy_disable_removes_the_hook_enable_wrote(tmp_path: Path, host: str, scope: str) -> None:
    from secfoo.automations.manager import disable_recipe

    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir()
    enabled = enable_recipe("secret-on-edit", host=host, project_dir=project, scope=scope, home_dir=home)
    disabled = disable_recipe("secret-on-edit", host=host, project_dir=project, scope=scope, home_dir=home)
    assert disabled.config_path == enabled.config_path
    assert disabled.action == "disabled"
