"""Tests for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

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


def test_host_mismatch_recursion_loop_dedup_budget_and_fail_open(tmp_path: Path):
    claude_stdin = (FIXTURES / "claude" / "v1" / "pre_shell.json").read_text(encoding="utf-8")

    # 1. Host mismatch warning when CURSOR_VERSION is present but --host claude is passed
    calls = 0

    def failing_scan(_recipe, _event, _files) -> DelegateOutcome:
        nonlocal calls
        calls += 1
        return DelegateOutcome(passed=False, findings_count=1, summary="AWS key found")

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
    assert calls == 1

    # 2. Deduplication: second call with identical recipe/session/diff skips scan
    _out2, code2, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CURSOR_VERSION": "1.2.3"},
        dedup_dir=tmp_path / "dedup1",
        delegate_fn=failing_scan,
    )
    assert code2 == 0
    assert calls == 1

    # 3. Recursion guard: SECFOO_HOOK_ACTIVE=1 skips scan
    out3, code3, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"SECFOO_HOOK_ACTIVE": "1"},
        dedup_dir=tmp_path / "dedup2",
        delegate_fn=failing_scan,
    )
    assert code3 == 0
    assert out3 == ""
    assert calls == 1

    # 4. Loop guard: stop_hook_active=true returns continue without scanning
    stop_payload = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True})
    _, code4, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stop_payload,
        env={},
        dedup_dir=tmp_path / "dedup3",
        delegate_fn=failing_scan,
    )
    assert code4 == 0
    assert calls == 1

    # 5. Budget expiry -> allow + backgrounded message
    user_recipes = tmp_path / "user-recipes"
    user_recipes.mkdir()
    (user_recipes / "fast-timeout.toml").write_text(
        'id = "fast-timeout"\nversion = 1\nevents = ["pre_shell"]\nbudget_seconds = 0\n',
        encoding="utf-8",
    )

    def slow_scan(_recipe: Recipe, _event, _files) -> DelegateOutcome:
        time.sleep(0.3)
        return DelegateOutcome(passed=True)

    out5, code5, _ = execute_hook(
        "fast-timeout",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
        user_recipes_dir=user_recipes,
        dedup_dir=tmp_path / "dedup4",
        delegate_fn=slow_scan,
    )
    assert code5 == 0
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
