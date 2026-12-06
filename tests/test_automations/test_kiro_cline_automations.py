"""Tests for Kiro and Cline hook adapters, debounce, and config writers (#251)."""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import enable_recipe, should_run_debounced

KIRO_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "kiro"
CLINE_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "cline"


def _load(base: Path, name: str) -> dict:
    return json.loads((base / name).read_text(encoding="utf-8"))


def test_kiro_parse_render_and_debounce(tmp_path: Path) -> None:
    pre = parse_for_host("kiro", _load(KIRO_FIXTURES, "pre_tool_use.json"), {"KIRO_VERSION": "3.4.0"})
    assert pre.event == "pre_shell"
    assert pre.command == "git commit -m 'wip'"
    assert pre.host_version == "3.4.0"

    fsave = parse_for_host("kiro", _load(KIRO_FIXTURES, "file_save.json"), {"KIRO_PROJECT_DIR": "/ws"})
    assert fsave.event == "file_save"
    assert fsave.edited_paths == ("package-lock.json", "src/app.ts")
    assert fsave.workspace_roots == ("/ws", "/repo")

    stop = parse_for_host("kiro", _load(KIRO_FIXTURES, "agent_stop.json"), {})
    assert stop.event == "stop"

    out_deny, rc = render_for_host("kiro", HookResult(event="pre_shell", decision="deny", reason="blocked"))
    assert rc == 2
    assert out_deny == "blocked"

    out_ctx, rc = render_for_host("kiro", HookResult(event="stop", decision="allow", message="2 findings"))
    assert rc == 0
    assert out_ctx == "2 findings"

    # Debounce checks
    assert should_run_debounced("kiro:file_save", window_seconds=5.0, state_dir=tmp_path, now=100.0) is True
    assert should_run_debounced("kiro:file_save", window_seconds=5.0, state_dir=tmp_path, now=102.0) is False
    assert should_run_debounced("kiro:file_save", window_seconds=5.0, state_dir=tmp_path, now=106.0) is True


def test_cline_parse_and_render() -> None:
    pre = parse_for_host("cline", _load(CLINE_FIXTURES, "pre_tool_use.json"), {"CLINE_VERSION": "3.1.0"})
    assert pre.event == "pre_shell"
    assert pre.tool_name == "execute_command"
    assert pre.command == "git commit -m 'wip'"
    assert pre.session_id == "cline-task-1"
    assert pre.host_version == "3.1.0"

    post = parse_for_host("cline", _load(CLINE_FIXTURES, "post_tool_use.json"), {})
    assert post.event == "post_edit"
    assert post.tool_name == "write_to_file"
    assert post.edited_paths == ("src/main.ts",)

    done = parse_for_host("cline", _load(CLINE_FIXTURES, "task_complete.json"), {})
    assert done.event == "stop"

    out_cancel, rc = render_for_host("cline", HookResult(event="pre_shell", decision="deny", reason="dangerous cmd"))
    assert rc == 0
    assert json.loads(out_cancel) == {"cancel": True, "errorMessage": "dangerous cmd"}

    out_ctx, rc = render_for_host("cline", HookResult(event="stop", decision="allow", message="1 high"))
    assert rc == 0
    assert json.loads(out_ctx) == {"contextModification": "1 high"}


def test_enable_recipe_for_kiro_and_cline(tmp_path: Path) -> None:
    kiro_change = enable_recipe("commit-guard", host="kiro", project_dir=tmp_path)
    assert kiro_change.config_path == tmp_path / ".kiro" / "hooks" / "secfoo-commit-guard.json"
    kiro_data = json.loads(kiro_change.config_path.read_text(encoding="utf-8"))
    assert kiro_data["version"] == "v1"
    assert kiro_data["hooks"][0]["trigger"] == "PreToolUse"

    cline_change = enable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert cline_change.config_path == tmp_path / ".clinerules" / "hooks" / "PreToolUse"
    assert "Hooks tab" in cline_change.note
    assert "secfoo hook commit-guard --host cline" in cline_change.config_path.read_text(encoding="utf-8")
