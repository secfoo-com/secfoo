"""Tests for GitHub Copilot CLI, VS Code, and cloud agent automations (#245)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.agents.copilot import CopilotAdapter
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    generate_copilot_plugin_hooks_json,
    list_enabled_recipes,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "copilot" / "1.0" / "events.json"


def test_copilot_cli_and_vscode_payload_round_trips(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("copilot")
    env = {"COPILOT_HOME": str(tmp_path)}

    pre = adapter.parse(events["cli_preToolUse"], env)
    assert pre.event == "pre_shell" and "git commit" in (pre.command or "")
    out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="High finding"))
    assert code == 0 and json.loads(out)["permissionDecision"] == "deny"

    vsc_pre = adapter.parse(events["vscode_PreToolUse"], env)
    assert vsc_pre.event == "pre_shell" and vsc_pre.command == "git push origin main"

    stop_out, _ = adapter.render(HookDecision(event="turn_end", decision="followup", reason="Fix F1"))
    assert json.loads(stop_out)["decision"] == "block"

    assert detect_host("claude-code", events["cli_preToolUse"], env) == "copilot"


def test_enable_disable_github_hooks_json_with_exec_args_and_claude_overlap_warning(tmp_path):
    proj = tmp_path / "repo"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text('{"hooks":{}}\n', encoding="utf-8")

    res = enable_automation("commit-guard", tool="copilot", scope="project", project_root=proj)
    assert any(".claude/settings.json" in w for w in res.warnings)
    cfg = json.loads((proj / ".github" / "hooks" / "secfoo.json").read_text(encoding="utf-8"))
    entry = cfg["hooks"]["preToolUse"][0]
    assert "exec" in entry and isinstance(entry["args"], list)
    assert entry["timeoutSec"] > 120
    assert list_enabled_recipes("copilot", project_root=proj) == {"commit-guard"}

    disable_automation("commit-guard", tool="copilot", scope="project", project_root=proj)
    assert list_enabled_recipes("copilot", project_root=proj) == set()


def test_copilot_plugin_hooks_layout_setup_workflow_and_recursion_guard(monkeypatch, tmp_path):
    plugin_doc = json.loads((ROOT / "plugins" / "copilot-secfoo" / "com.github.copilot" / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    assert plugin_doc == generate_copilot_plugin_hooks_json()
    assert (ROOT / "examples" / "automations" / "copilot" / "copilot-setup-steps.yml").is_file()
    assert (ROOT / "docs" / "automations-copilot.md").is_file()

    # Verify nested CopilotAdapter injects SECFOO_AUTOMATION_DEPTH=1
    adapter = CopilotAdapter()
    adapter.configure_automation_depth("1")
    seen_env = {}

    class _FakeProc:
        returncode = 0

        def communicate(self, input=None, timeout=None):
            return "", ""

    def _fake_popen(cmd, **kwargs):
        nonlocal seen_env
        seen_env = kwargs.get("env") or {}
        return _FakeProc()

    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda x: "copilot")
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    adapter.run("review", workdir=tmp_path)
    assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"

    hook_res = run_hook(
        recipe_id="commit-guard",
        host="copilot",
        stdin_text=json.dumps({"hookEventName": "preToolUse", "toolArgs": {"command": "git commit -m x"}}),
        env=seen_env,
    )
    assert hook_res.exit_code == 0 and hook_res.stdout == ""
