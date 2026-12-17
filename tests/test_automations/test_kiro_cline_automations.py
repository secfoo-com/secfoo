"""Tests for Kiro and Cline hook adapters, debounce, and config writers (#251)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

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


def test_cline_enables_multiple_recipes_and_disables_one_without_removing_the_other(tmp_path: Path) -> None:
    first = enable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    second = enable_recipe("pr-security-review", host="cline", project_dir=tmp_path)

    assert first.action == "enabled"
    assert first.changed is True
    assert second.action == "enabled"
    assert second.changed is True
    assert second.config_path == first.config_path

    hook_path = first.config_path
    content = hook_path.read_text(encoding="utf-8")
    assert "secfoo hook commit-guard --host cline" in content
    assert "secfoo hook pr-security-review --host cline" in content

    again = enable_recipe("pr-security-review", host="cline", project_dir=tmp_path)
    assert again.action == "unchanged"
    assert again.changed is False

    dry = disable_recipe("commit-guard", host="cline", project_dir=tmp_path, dry_run=True)
    assert dry.action == "disabled"
    assert "secfoo hook commit-guard --host cline" in hook_path.read_text(encoding="utf-8")

    removed_one = disable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert removed_one.action == "disabled"
    assert hook_path.is_file()
    remaining_text = hook_path.read_text(encoding="utf-8")
    assert "secfoo hook commit-guard --host cline" not in remaining_text
    assert "secfoo hook pr-security-review --host cline" in remaining_text
    assert status_automations(tmp_path) == [
        {"host": "cline", "recipe": "pr-security-review", "event": "PreToolUse", "path": str(hook_path)}
    ]

    removed_last = disable_recipe("pr-security-review", host="cline", project_dir=tmp_path)
    assert removed_last.action == "disabled"
    assert not hook_path.exists()
    assert status_automations(tmp_path) == []


def test_cline_upgrades_legacy_single_recipe_hook(tmp_path: Path) -> None:
    hook_path = tmp_path / ".clinerules" / "hooks" / "PreToolUse"
    hook_path.parent.mkdir(parents=True)
    hook_path.write_text("#!/usr/bin/env sh\nexec secfoo hook commit-guard --host cline\n", encoding="utf-8")

    change = enable_recipe("pr-security-review", host="cline", project_dir=tmp_path)
    assert change.action == "enabled"
    text = hook_path.read_text(encoding="utf-8")
    assert "secfoo hook commit-guard --host cline" in text
    assert "secfoo hook pr-security-review --host cline" in text


def test_cline_never_modifies_user_script_even_if_it_calls_secfoo(tmp_path: Path) -> None:
    own = tmp_path / ".clinerules" / "hooks" / "PreToolUse"
    own.parent.mkdir(parents=True)
    original = "#!/bin/sh\nmy-own-linter\nsecfoo hook commit-guard --host cline\n"
    own.write_text(original, encoding="utf-8", newline="\n")

    change = enable_recipe("pr-security-review", host="cline", project_dir=tmp_path)
    assert change.action == "skipped"
    assert own.read_text(encoding="utf-8") == original

    unchanged = disable_recipe("commit-guard", host="cline", project_dir=tmp_path)
    assert unchanged.action == "unchanged"
    assert own.is_file()
    assert own.read_text(encoding="utf-8") == original


def _find_posix_sh() -> str | None:
    sh = shutil.which("sh")
    if sh:
        return sh
    git_sh = Path(r"C:\Program Files\Git\bin\sh.exe")
    if os.name == "nt" and git_sh.is_file():
        return str(git_sh)
    return None


def test_cline_multi_recipe_script_runs_all_and_denies_if_any_denies(tmp_path: Path) -> None:
    sh = _find_posix_sh()
    if not sh:
        pytest.skip("POSIX sh not available")

    proj = tmp_path / "proj"
    proj.mkdir()
    enable_recipe("commit-guard", host="cline", project_dir=proj)
    hook_path = enable_recipe("pr-security-review", host="cline", project_dir=proj).config_path

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    resp_dir = tmp_path / "responses"
    resp_dir.mkdir()
    calls_log = tmp_path / "calls.log"
    stdin_log = tmp_path / "stdin.log"

    # Use forward-slash paths inside the sh shim so Git Bash on Windows resolves them cleanly.
    fake_secfoo = bin_dir / "secfoo"
    fake_secfoo.write_text(
        "\n".join(
            [
                "#!/usr/bin/env sh",
                'recipe="$2"',
                'payload=$(cat)',
                f'printf \'%s\\n\' "$recipe" >> "{calls_log.as_posix()}"',
                f'printf \'%s\\n\' "$payload" >> "{stdin_log.as_posix()}"',
                f'cat "{resp_dir.as_posix()}/$recipe"',
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    fake_secfoo.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    payload = '{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":{"command":"git push"}}}'

    # Case 1: first recipe allows, second denies -> both run and output is deny.
    (resp_dir / "commit-guard").write_text('{"cancel": false}\n', encoding="utf-8", newline="\n")
    (resp_dir / "pr-security-review").write_text(
        '{"cancel": true, "errorMessage": "high severity finding"}\n', encoding="utf-8", newline="\n"
    )
    res1 = subprocess.run([sh, str(hook_path)], input=payload, text=True, capture_output=True, env=env, check=True)
    assert json.loads(res1.stdout) == {"cancel": True, "errorMessage": "high severity finding"}
    assert calls_log.read_text(encoding="utf-8").splitlines() == ["commit-guard", "pr-security-review"]
    assert stdin_log.read_text(encoding="utf-8").splitlines() == [payload, payload]

    # Case 2: first recipe denies -> short-circuits immediately on deny.
    calls_log.write_text("", encoding="utf-8")
    (resp_dir / "commit-guard").write_text(
        '{"cancel": true, "errorMessage": "secret detected"}\n', encoding="utf-8", newline="\n"
    )
    (resp_dir / "pr-security-review").write_text('{"cancel": false}\n', encoding="utf-8", newline="\n")
    res2 = subprocess.run([sh, str(hook_path)], input=payload, text=True, capture_output=True, env=env, check=True)
    assert json.loads(res2.stdout) == {"cancel": True, "errorMessage": "secret detected"}
    assert calls_log.read_text(encoding="utf-8").splitlines() == ["commit-guard"]

    # Case 3: both allow -> both run and output allows.
    calls_log.write_text("", encoding="utf-8")
    (resp_dir / "commit-guard").write_text('{"cancel": false}\n', encoding="utf-8", newline="\n")
    res3 = subprocess.run([sh, str(hook_path)], input=payload, text=True, capture_output=True, env=env, check=True)
    assert json.loads(res3.stdout) == {"cancel": False}
    assert calls_log.read_text(encoding="utf-8").splitlines() == ["commit-guard", "pr-security-review"]
