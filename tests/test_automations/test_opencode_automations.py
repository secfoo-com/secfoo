"""Tests for OpenCode hook host adapter and TS plugin generation (#250)."""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import disable_recipe, enable_recipe

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "hooks" / "opencode"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_opencode_parse_and_render() -> None:
    before = parse_for_host("opencode", _load("execute_before.json"), {"OPENCODE_VERSION": "1.0.5"})
    assert before.event == "pre_shell"
    assert before.tool_name == "bash"
    assert before.command == "git commit -m 'wip'"
    assert before.session_id == "oc-sess-1"
    assert before.host_version == "1.0.5"

    after = parse_for_host("opencode", _load("execute_after.json"), {"OPENCODE_PROJECT_DIR": "/ws"})
    assert after.event == "post_edit"
    assert after.edited_paths == ("src/app.ts",)
    assert after.workspace_roots == ("/ws", "/repo")

    idle = parse_for_host("opencode", _load("session_idle.json"), {})
    assert idle.event == "stop"

    created = parse_for_host("opencode", _load("session_created.json"), {})
    assert created.event == "session_start"

    out_deny, rc = render_for_host("opencode", HookResult(event="pre_shell", decision="deny", reason="blocked"))
    assert rc == 0
    assert json.loads(out_deny) == {"action": "deny", "reason": "blocked"}

    out_stop, rc = render_for_host("opencode", HookResult(event="stop", decision="deny", reason="fix findings"))
    assert rc == 0
    assert json.loads(out_stop) == {"action": "prompt", "text": "fix findings"}

    out_syn, rc = render_for_host("opencode", HookResult(event="session_start", decision="allow", message="1 high"))
    assert rc == 0
    assert json.loads(out_syn) == {"action": "synthetic", "text": "1 high"}


def test_opencode_enable_and_disable_ts_plugin_without_touching_siblings(tmp_path: Path) -> None:
    other_plugin = tmp_path / ".opencode" / "plugins" / "custom.ts"
    other_plugin.parent.mkdir(parents=True)
    other_plugin.write_text("export const Custom = () => ({});\n", encoding="utf-8")

    change = enable_recipe("commit-guard", host="opencode", project_dir=tmp_path)
    plugin_path = tmp_path / ".opencode" / "plugins" / "secfoo.ts"
    assert change.config_path == plugin_path
    assert change.action == "enabled"

    ts = plugin_path.read_text(encoding="utf-8")
    assert "shell: false" in ts
    assert "SECFOO_AUTOMATION_DEPTH" in ts
    assert "eval(" not in ts

    # Disable removes only secfoo.ts, preserving sibling custom.ts
    dis = disable_recipe("commit-guard", host="opencode", project_dir=tmp_path)
    assert dis.action == "disabled"
    assert not plugin_path.exists()
    assert other_plugin.exists()


def test_opencode_disable_keeps_other_recipes_in_the_plugin(tmp_path: Path) -> None:
    enable_recipe("commit-guard", host="opencode", project_dir=tmp_path)
    enable_recipe("secret-on-edit", host="opencode", project_dir=tmp_path)
    plugin = tmp_path / ".opencode" / "plugins" / "secfoo.ts"

    assert disable_recipe("commit-guard", host="opencode", project_dir=tmp_path).action == "disabled"
    assert plugin.is_file()
    ts = plugin.read_text(encoding="utf-8")
    assert '"secret-on-edit"' in ts
    assert '"commit-guard"' not in ts

    assert disable_recipe("commit-guard", host="opencode", project_dir=tmp_path).action == "unchanged"
    assert disable_recipe("secret-on-edit", host="opencode", project_dir=tmp_path).action == "disabled"
    assert not plugin.exists()
