"""Tests for #243: Claude Code automations (hooks, scopes, doctor, plugin bundle)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import disable_recipe, doctor_automations, enable_recipe

ROOT = Path(__file__).resolve().parents[2]
CLAUDE_FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "claude" / "v1"


@pytest.mark.parametrize(
    ("fixture_name", "expected_event", "expected_loop"),
    [
        ("pre_shell.json", "pre_shell", False),
        ("post_edit.json", "post_edit", False),
        ("stop.json", "stop", False),
        ("stop_loop.json", "stop", True),
        ("session_start.json", "session_start", False),
        ("session_end.json", "session_end", False),
    ],
)
def test_claude_code_fixtures_parse_all_events(fixture_name: str, expected_event: str, expected_loop: bool):
    payload = json.loads((CLAUDE_FIXTURES / fixture_name).read_text(encoding="utf-8"))
    event = parse_for_host("claude", payload, {"CLAUDE_PROJECT_DIR": "/repo"})
    assert event.event == expected_event
    assert event.loop_active is expected_loop


def test_claude_code_render_session_start_and_stop_block():
    start_out, start_code = render_for_host(
        "claude",
        HookResult(decision="warn", event="session_start", message="2 open High findings"),
    )
    assert start_code == 0
    assert json.loads(start_out)["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "2 open High findings" in json.loads(start_out)["hookSpecificOutput"]["additionalContext"]

    stop_out, stop_code = render_for_host(
        "claude",
        HookResult(decision="deny", event="stop", reason="Fix SQLi first"),
    )
    assert stop_code == 0
    assert json.loads(stop_out) == {"decision": "block", "reason": "Fix SQLi first"}


@pytest.mark.parametrize(
    ("scope", "expected_rel"),
    [
        ("project", Path(".claude") / "settings.json"),
        ("local", Path(".claude") / "settings.local.json"),
        ("user", Path(".claude") / "settings.json"),
    ],
)
def test_claude_enable_disable_all_three_scopes_preserve_other_settings(
    tmp_path: Path, scope: str, expected_rel: Path
):
    project_dir = tmp_path / "proj"
    home_dir = tmp_path / "home"
    base_dir = home_dir if scope == "user" else project_dir
    cfg = base_dir / expected_rel
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"permissions": {"allow": ["Read"]}}), encoding="utf-8")

    en = enable_recipe("commit-guard", host="claude", project_dir=project_dir, scope=scope, home_dir=home_dir)
    assert en.changed is True and en.config_path == cfg
    saved = json.loads(cfg.read_text(encoding="utf-8"))
    assert saved["permissions"] == {"allow": ["Read"]}
    assert "PreToolUse" in saved["hooks"]

    dis = disable_recipe("commit-guard", host="claude", project_dir=project_dir, scope=scope, home_dir=home_dir)
    assert dis.changed is True
    assert json.loads(cfg.read_text(encoding="utf-8"))["hooks"]["PreToolUse"] == []


def test_doctor_detects_disable_all_hooks_and_managed_only(tmp_path: Path):
    proj = tmp_path / "proj"
    home = tmp_path / "home"
    (proj / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.local.json").write_text(
        json.dumps({"disableAllHooks": True}), encoding="utf-8"
    )
    (home / ".claude" / "settings.json").write_text(
        json.dumps({"allowManagedHooksOnly": True}), encoding="utf-8"
    )

    issues = doctor_automations(proj, home_dir=home)
    assert any("disableAllHooks" in item for item in issues)
    assert any("allowManagedHooksOnly" in item for item in issues)


def test_claude_plugin_hooks_and_commands_present():
    plugin_dir = ROOT / "plugins" / "secfoo"
    hooks = json.loads((plugin_dir / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    # pr-security-review is a pre-push gate on PreToolUse, not a Stop hook (#345).
    assert set(hooks["hooks"].keys()) == {"PreToolUse", "PostToolUse"}
    assert (plugin_dir / "commands" / "automations.md").is_file()
    assert (plugin_dir / "commands" / "fix-findings.md").is_file()
    assert (ROOT / "docs" / "automations.md").is_file()


def test_claude_secret_on_edit_sets_async_true(tmp_path: Path):
    change = enable_recipe("secret-on-edit", host="claude", project_dir=tmp_path)
    assert change.changed is True
    data = json.loads(change.config_path.read_text(encoding="utf-8"))
    assert data["hooks"]["PostToolUse"][0]["hooks"][0]["async"] is True


def test_claude_enable_matches_plugin_hooks(tmp_path: Path):
    """`automations enable --host claude` writes the same hooks as the plugin's hooks.json (#353)."""
    plugin = json.loads((ROOT / "plugins" / "secfoo" / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    plugin_hooks = {
        h["command"]: (event, entry.get("matcher"), h)
        for event, entries in plugin["hooks"].items()
        for entry in entries
        for h in entry["hooks"]
    }
    for recipe_id in ("commit-guard", "secret-on-edit"):
        enable_recipe(recipe_id, host="claude", project_dir=tmp_path)
    saved = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]

    for event, entries in saved.items():
        for entry in entries:
            for hook in entry["hooks"]:
                plugin_event, plugin_matcher, plugin_hook = plugin_hooks[hook["command"]]
                assert event == plugin_event
                assert entry["matcher"] == plugin_matcher
                assert hook.get("async", False) is plugin_hook.get("async", False)

    post_hook = saved["PostToolUse"][0]["hooks"][0]
    assert post_hook["async"] is True
    assert "async" not in saved["PreToolUse"][0]["hooks"][0]
