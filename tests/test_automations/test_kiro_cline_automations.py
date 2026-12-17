"""Tests for Kiro and Cline hook adapters, debounce, and config writers (#251)."""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import (
    disable_recipe,
    doctor_automations,
    enable_recipe,
    should_run_debounced,
    status_automations,
)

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


def test_kiro_and_cline_enable_status_disable_round_trip(tmp_path: Path) -> None:
    enable_recipe("commit-guard", host="kiro", project_dir=tmp_path)
    enable_recipe("secret-on-edit", host="cline", project_dir=tmp_path)
    found = {(row["host"], row["event"]) for row in status_automations(tmp_path)}
    assert ("kiro", "secfoo-commit-guard") in found
    assert ("cline", "PostToolUse") in found
    assert doctor_automations(tmp_path, home_dir=tmp_path) == []

    assert disable_recipe("commit-guard", host="kiro", project_dir=tmp_path).action == "disabled"
    assert disable_recipe("secret-on-edit", host="cline", project_dir=tmp_path).action == "disabled"
    assert status_automations(tmp_path) == []
    assert disable_recipe("secret-on-edit", host="cline", project_dir=tmp_path).action == "unchanged"


def test_cline_never_overwrites_or_deletes_a_users_own_hook(tmp_path: Path) -> None:
    own = tmp_path / ".clinerules" / "hooks" / "PreToolUse"
    own.parent.mkdir(parents=True)
    own.write_text("#!/bin/sh\nmy-own-linter\n", encoding="utf-8")

    change = enable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert change.action == "skipped"
    assert "my-own-linter" in own.read_text(encoding="utf-8")
    assert disable_recipe("commit-guard", host="cline", project_dir=tmp_path).action == "unchanged"
    assert own.is_file()


def test_cline_multiple_recipes_per_event_enable_and_disable(tmp_path: Path) -> None:
    first = enable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert first.action == "enabled"

    # Enable a second recipe (using a user recipe on the same PreToolUse event).
    recipes_dir = tmp_path / "recipes"
    recipes_dir.mkdir()
    (recipes_dir / "second-guard.toml").write_text(
        'id = "second-guard"\nversion = 1\ndescription = "Second pre-shell guard"\n'
        'events = ["pre_shell"]\nskills = ["sast"]\n',
        encoding="utf-8",
    )
    second = enable_recipe("second-guard", host="cline", project_dir=tmp_path, user_recipes_dir=recipes_dir)
    assert second.action == "enabled"
    assert second.config_path == first.config_path

    content = first.config_path.read_text(encoding="utf-8")
    assert "secfoo hook commit-guard --host cline" in content
    assert "secfoo hook second-guard --host cline" in content

    # Disabling first leaves second active.
    dis1 = disable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert dis1.action == "disabled"
    assert first.config_path.is_file()
    remaining = first.config_path.read_text(encoding="utf-8")
    assert "secfoo hook commit-guard --host cline" not in remaining
    assert "secfoo hook second-guard --host cline" in remaining

    # Disabling last removes the file.
    dis2 = disable_recipe("second-guard", host="cline", project_dir=tmp_path)
    assert dis2.action == "disabled"
    assert not first.config_path.exists()


def test_debounce_state_lives_in_the_secfoo_store_not_the_project(tmp_path: Path, monkeypatch) -> None:
    store = tmp_path / "store"
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setattr("secfoo.config.STORE_DIR", store)
    monkeypatch.chdir(project)
    assert should_run_debounced("file.py", now=100.0) is True
    assert should_run_debounced("file.py", now=101.0) is False
    assert not (project / ".secfoo").exists()
    assert any((store / "hook-debounce").iterdir())
