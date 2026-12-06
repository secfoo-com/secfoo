"""Tests for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from secfoo import runner as secfoo_runner
from secfoo.automations.engine import DelegateOutcome, execute_hook
from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import (
    disable_recipe,
    doctor_automations,
    enable_recipe,
    status_automations,
)
from secfoo.automations.recipes import Recipe, load_recipes
from secfoo.cli import app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "hooks"
runner = CliRunner()


def test_builtin_recipes_load_and_never_from_repo(tmp_path: Path):
    recipes = load_recipes(user_dir=tmp_path / "empty-user")
    assert "commit-guard" in recipes
    assert "secret-on-edit" in recipes
    assert "pr-security-review" in recipes
    assert recipes["commit-guard"].matches_shell("git commit -m 'ok'")
    assert not recipes["commit-guard"].matches_shell("ls -la")


@pytest.mark.parametrize(
    ("host", "fixture_rel", "expected_key"),
    [
        ("claude", "claude/v1/pre_shell.json", "hookSpecificOutput"),
        ("cursor", "cursor/v1/pre_shell.json", "permission"),
    ],
)
def test_recorded_stdin_fixtures_parse_and_render_roundtrip(
    host: str, fixture_rel: str, expected_key: str
):
    raw = (FIXTURES / fixture_rel).read_text(encoding="utf-8")
    payload = json.loads(raw)
    event = parse_for_host(host, payload, {})
    assert event.event == "pre_shell"
    assert "git commit" in event.command

    out, code = render_for_host(
        host,
        HookResult(decision="deny", event="pre_shell", reason="secret detected"),
    )
    assert code == 0
    rendered = json.loads(out)
    assert expected_key in rendered


def test_host_mismatch_recursion_loop_dedup_nonblocking_budget_and_fail_open(tmp_path: Path):
    claude_stdin = (FIXTURES / "claude" / "v1" / "pre_shell.json").read_text(encoding="utf-8")
    calls: list[str] = []

    def failing_scan(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        return DelegateOutcome(passed=False, findings_count=1, summary="AWS key found")

    # 1. Host mismatch warning when CURSOR_VERSION is present but --host claude is passed
    out, code, warn = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CURSOR_VERSION": "1.2.3"},
        dedup_dir=tmp_path / "dedup1",
        delegate_fn=failing_scan,
    )
    assert code == 0
    assert warn is not None and "cursor" in warn
    assert json.loads(out)["permission"] == "deny"
    assert len(calls) == 1

    # 2. Deduplication: second call with identical recipe/session/diff skips scan
    execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CURSOR_VERSION": "1.2.3"},
        dedup_dir=tmp_path / "dedup1",
        delegate_fn=failing_scan,
    )
    assert len(calls) == 1

    # 3. Recursion guard: SECFOO_HOOK_ACTIVE=1 skips scan
    out3, _, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"SECFOO_HOOK_ACTIVE": "1"},
        dedup_dir=tmp_path / "dedup2",
        delegate_fn=failing_scan,
    )
    assert out3 == ""
    assert len(calls) == 1

    # 4. Loop guard: stop_hook_active=true returns continue without scanning
    stop_payload = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True})
    execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stop_payload,
        env={},
        dedup_dir=tmp_path / "dedup3",
        delegate_fn=failing_scan,
    )
    assert len(calls) == 1

    # 5. Non-blocking budget expiry: returns immediately (<0.3s) and spawns detached background scan
    user_recipes = tmp_path / "user-recipes"
    user_recipes.mkdir()
    (user_recipes / "fast-timeout.toml").write_text(
        'id = "fast-timeout"\nversion = 1\nevents = ["pre_shell"]\nbudget_seconds = 0\nskills = ["sast"]\n',
        encoding="utf-8",
    )

    def slow_scan(_recipe: Recipe, _event, _files) -> DelegateOutcome:
        time.sleep(0.8)
        return DelegateOutcome(passed=True)

    with patch("secfoo.automations.engine._spawn_background_scan") as spawn_mock:
        started = time.monotonic()
        out5, _, _ = execute_hook(
            "fast-timeout",
            declared_host="claude",
            stdin_text=claude_stdin,
            env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
            user_recipes_dir=user_recipes,
            dedup_dir=tmp_path / "dedup4",
            delegate_fn=slow_scan,
        )
        elapsed = time.monotonic() - started
    assert elapsed < 0.4
    assert spawn_mock.called
    assert "background" in out5

    # 6. Fail-open on malformed JSON stdin
    out6, code6, warn6 = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text="{not valid json",
        dedup_dir=tmp_path / "dedup5",
    )
    assert code6 == 0
    assert out6 == ""
    assert warn6 is not None


def test_default_delegate_runner_executes_runner_and_blocks_on_findings(tmp_path: Path):
    edit_payload = json.dumps(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": str(tmp_path / "app.py")},
            "cwd": str(tmp_path),
            "session_id": "sess-real-runner",
        }
    )
    # Seed a high-severity finding from execute_runs -> secret-on-edit warns!
    fake_outcome = SimpleNamespace(
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
    )
    with patch.object(secfoo_runner, "execute_runs", return_value=[fake_outcome]) as run_mock:
        out, code, _ = execute_hook(
            "secret-on-edit",
            declared_host="claude",
            stdin_text=edit_payload,
            env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
            dedup_dir=tmp_path / "dedup-real",
        )
    assert code == 0
    assert run_mock.called
    assert "1 medium+ issue(s)" in json.loads(out)["systemMessage"]


def test_automations_enable_disable_idempotent_dry_run_and_cli(tmp_path: Path):
    claude_cfg = tmp_path / ".claude" / "settings.json"
    claude_cfg.parent.mkdir(parents=True)
    claude_cfg.write_text(json.dumps({"unrelatedKey": "keep-me"}), encoding="utf-8")

    # Dry-run writes nothing
    dry = enable_recipe("commit-guard", host="claude", project_dir=tmp_path, dry_run=True)
    assert dry.changed is True
    assert "hooks" not in json.loads(claude_cfg.read_text(encoding="utf-8"))

    # Enable is idempotent and preserves unrelated keys
    first = enable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    second = enable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    assert first.changed is True
    assert second.changed is False
    saved = json.loads(claude_cfg.read_text(encoding="utf-8"))
    assert saved["unrelatedKey"] == "keep-me"
    assert len(saved["hooks"]["PreToolUse"]) == 1

    assert len(status_automations(tmp_path)) == 1
    assert doctor_automations(tmp_path) == []

    # Disable removes only secfoo hook
    dis = disable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    assert dis.changed is True
    assert status_automations(tmp_path) == []
    assert json.loads(claude_cfg.read_text(encoding="utf-8"))["unrelatedKey"] == "keep-me"

    # CLI smoke test
    res = runner.invoke(app, ["automations", "list"])
    assert res.exit_code == 0
    assert "commit-guard" in res.output
