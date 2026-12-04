"""Tests for Factory Droid hook adapter, config merge, and droid exec recursion guard (#249)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.agents.droid import DroidAdapter
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    list_enabled_recipes,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "droid" / "0.227" / "events.json"


def test_droid_fixtures_reuse_claude_semantics_and_override_host():
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("droid")
    env = {"DROID_SESSION_ID": "droid-sess-1"}
    assert detect_host("claude-code", events["PreToolUse"], env) == "droid"

    pre = adapter.parse(events["PreToolUse"], env)
    assert pre.event == "pre_shell" and pre.host_version == "0.227.0"
    deny_out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="Blocked"))
    assert code == 0 and json.loads(deny_out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    post = adapter.parse(events["PostToolUse"], env)
    assert post.event == "post_edit" and post.tool_name == "ApplyPatch"


def test_droid_factory_hooks_json_matcher_timeout_and_fail_open(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    enable_automation("commit-guard", tool="droid", scope="project", project_root=proj)
    enable_automation("dependency-watch", tool="droid", scope="project", project_root=proj)

    doc = json.loads((proj / ".factory" / "hooks.json").read_text(encoding="utf-8"))
    assert doc["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] >= 135
    assert doc["hooks"]["PostToolUse"][0]["matcher"] == "Create|Edit|ApplyPatch"
    assert "onFailure" not in json.dumps(doc)
    assert list_enabled_recipes("droid", project_root=proj) == {"commit-guard", "dependency-watch"}

    disable_automation("commit-guard", tool="droid", scope="project", project_root=proj)
    assert list_enabled_recipes("droid", project_root=proj) == {"dependency-watch"}


def test_droid_exec_nested_recursion_guard(monkeypatch, tmp_path):
    adapter = DroidAdapter()
    adapter.configure_automation_depth("1")
    seen_env = {}

    class _Proc:
        returncode = 0

        def communicate(self, input=None, timeout=None):
            return json.dumps({"result": "ok"}), ""

    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda x: "droid")
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: (seen_env.update(kw.get("env") or {}) or _Proc()))
    adapter.run("review", workdir=tmp_path)
    assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"

    hook_res = run_hook(
        recipe_id="commit-guard",
        host="droid",
        stdin_text='{"hook_event_name":"PreToolUse","tool_input":{"command":"git commit -m nested"}}',
        env=seen_env,
    )
    assert hook_res.exit_code == 0 and hook_res.stdout == ""
