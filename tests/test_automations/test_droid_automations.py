"""Tests for Factory Droid hook adapter, config, and nested droid exec recursion guard (#249)."""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.automations.engine import execute_hook
from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import disable_recipe, enable_recipe

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "droid"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_droid_parse_and_render() -> None:
    pre = parse_for_host(
        "droid",
        _load("pre_tool_use.json"),
        {"FACTORY_PROJECT_DIR": "/ws", "DROID_VERSION": "0.9.1"},
    )
    assert pre.event == "pre_shell"
    assert pre.command == "git commit -m 'wip'"
    assert pre.workspace_roots == ("/ws", "/repo")
    assert pre.host_version == "0.9.1"

    post = parse_for_host("droid", _load("post_tool_use.json"), {})
    assert post.event == "post_edit"
    assert post.edited_paths == ("src/main.py",)

    stop = parse_for_host("droid", _load("stop.json"), {})
    assert stop.event == "stop"
    assert stop.loop_active is True

    start = parse_for_host("droid", _load("session_start.json"), {})
    assert start.event == "session_start"

    out_deny, rc = render_for_host("droid", HookResult(event="pre_shell", decision="deny", reason="blocked"))
    assert rc == 2
    assert out_deny == "blocked"

    out_stop, rc = render_for_host("droid", HookResult(event="stop", decision="deny", reason="findings remain"))
    assert rc == 0
    assert json.loads(out_stop) == {"decision": "block", "reason": "findings remain"}


def test_droid_enable_writes_factory_hooks_json_without_on_failure_block(tmp_path: Path) -> None:
    change = enable_recipe("commit-guard", host="droid", project_dir=tmp_path)
    cfg_path = tmp_path / ".factory" / "hooks.json"
    assert change.config_path == cfg_path
    assert change.action == "enabled"

    edit_change = enable_recipe("secret-on-edit", host="droid", project_dir=tmp_path)
    assert edit_change.action == "enabled"

    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["hooks"]["PostToolUse"][0]["matcher"] == "Create|Edit|ApplyPatch"
    assert "onFailure" not in json.dumps(data)

    home = tmp_path / "home"
    user_change = enable_recipe("commit-guard", host="droid", project_dir=tmp_path, scope="user", home_dir=home)
    assert user_change.config_path == home / ".factory" / "hooks.json"
    assert user_change.config_path.exists()


def test_droid_exec_nested_recursion_guard(tmp_path: Path) -> None:
    called = False

    def _never_called(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("delegate runner must not execute inside nested droid exec")

    stdout, rc, _warn = execute_hook(
        recipe_id="commit-guard",
        declared_host="droid",
        stdin_text=json.dumps(_load("pre_tool_use.json")),
        env={"SECFOO_HOOK_ACTIVE": "1"},
        dedup_dir=tmp_path,
        delegate_fn=_never_called,
    )
    assert rc == 0
    assert stdout == ""
    assert called is False


def test_droid_user_scope_disable_removes_the_hook_enable_wrote(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir()
    enabled = enable_recipe("commit-guard", host="droid", project_dir=project, scope="user", home_dir=home)
    disabled = disable_recipe("commit-guard", host="droid", project_dir=project, scope="user", home_dir=home)
    assert disabled.config_path == enabled.config_path == home / ".factory" / "hooks.json"
    assert disabled.action == "disabled"
