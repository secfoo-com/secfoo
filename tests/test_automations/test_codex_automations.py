"""Tests for OpenAI Codex hook adapter, trust doctor, and automation config (#246)."""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import doctor_automations, enable_recipe

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "codex"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_codex_parse_all_events() -> None:
    pre = parse_for_host("codex", _load("pre_tool_use.json"), {"CODEX_CLI_VERSION": "0.1.0"})
    assert pre.event == "pre_shell"
    assert pre.tool_name == "Bash"
    assert pre.command == "git commit -m 'wip'"
    assert pre.host_version == "0.1.0"

    post = parse_for_host("codex", _load("post_tool_use.json"), {"CODEX_PROJECT_DIR": "/ws"})
    assert post.event == "post_edit"
    assert post.edited_paths == ("requirements.txt",)
    assert post.workspace_roots == ("/ws", "/repo")

    stop = parse_for_host("codex", _load("stop.json"), {})
    assert stop.event == "stop"
    assert stop.loop_active is True

    start = parse_for_host("codex", _load("session_start.json"), {})
    assert start.event == "session_start"

    end = parse_for_host("codex", _load("session_end.json"), {})
    assert end.event == "session_end"


def test_codex_render_decisions() -> None:
    out_deny, rc = render_for_host("codex", HookResult(event="pre_shell", decision="deny", reason="secret detected"))
    assert rc == 0
    assert json.loads(out_deny) == {
        "permissionDecision": "deny",
        "permissionDecisionReason": "secret detected",
    }

    out_allow, rc = render_for_host("codex", HookResult(event="pre_shell", decision="allow"))
    assert rc == 0
    assert json.loads(out_allow) == {"permissionDecision": "allow"}

    out_stop, rc = render_for_host("codex", HookResult(event="stop", decision="deny", reason="findings remain"))
    assert rc == 0
    assert json.loads(out_stop) == {"decision": "block", "reason": "findings remain"}

    out_start, rc = render_for_host("codex", HookResult(event="session_start", decision="allow", message="3 open"))
    assert rc == 0
    assert json.loads(out_start) == {"additionalContext": "3 open"}

    out_end, rc = render_for_host("codex", HookResult(event="session_end", decision="allow", message="flushed"))
    assert rc == 0
    assert out_end == ""


def test_codex_enable_recipe_writes_hooks_json_and_trust_note(tmp_path: Path) -> None:
    change = enable_recipe("commit-guard", host="codex", project_dir=tmp_path)
    cfg_path = tmp_path / ".codex" / "hooks.json"
    assert change.config_path == cfg_path
    assert change.action == "enabled"
    assert "trust" in change.note.lower()
    assert "--dangerously-bypass-hook-trust" not in change.note

    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    pre_entries = data["hooks"]["PreToolUse"]
    assert len(pre_entries) == 1
    assert pre_entries[0]["matcher"] == "^Bash$"
    assert pre_entries[0]["hooks"][0]["command"] == "secfoo hook commit-guard --host codex"

    post_change = enable_recipe("secret-on-edit", host="codex", project_dir=tmp_path)
    assert post_change.action == "enabled"
    post_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert post_data["hooks"]["PostToolUse"][0]["hooks"][0]["async"] is True

    home = tmp_path / "home"
    user_change = enable_recipe("commit-guard", host="codex", project_dir=tmp_path, scope="user", home_dir=home)
    assert user_change.config_path == home / ".codex" / "hooks.json"
    assert user_change.config_path.exists()


def test_codex_doctor_detects_disabled_features_and_dual_format(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    (codex_dir / "hooks.json").write_text('{"hooks": {"PreToolUse": []}}\n', encoding="utf-8")
    (codex_dir / "config.toml").write_text("[features]\ncodex_hooks = false\n\n[hooks]\n", encoding="utf-8")

    issues = doctor_automations(tmp_path, tool="codex")
    assert any("disabled" in issue for issue in issues)
    assert any("config.toml" in issue for issue in issues)


def test_codex_user_scope_disable_removes_the_hook_enable_wrote(tmp_path: Path) -> None:
    from secfoo.automations.manager import disable_recipe

    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir()
    enabled = enable_recipe("commit-guard", host="codex", project_dir=project, scope="user", home_dir=home)
    disabled = disable_recipe("commit-guard", host="codex", project_dir=project, scope="user", home_dir=home)
    assert disabled.config_path == enabled.config_path == home / ".codex" / "hooks.json"
    assert disabled.action == "disabled"


def test_doctor_tool_codex_skips_claude_settings_checks(tmp_path: Path) -> None:
    from secfoo.automations.manager import doctor_automations

    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text('{"disableAllHooks": true}', encoding="utf-8")
    assert doctor_automations(tmp_path, tool="codex", home_dir=tmp_path) == []
    assert doctor_automations(tmp_path, tool="claude", home_dir=tmp_path) != []
