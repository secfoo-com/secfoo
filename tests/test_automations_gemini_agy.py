"""Tests for Gemini CLI and Antigravity (agy) automations (#247)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.agents.antigravity import AntigravityAdapter
from secfoo.agents.gemini import GeminiAdapter
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    generate_gemini_extension_hooks_json,
    list_enabled_recipes,
)

ROOT = Path(__file__).resolve().parents[1]
GEM_FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "gemini-cli" / "0.38" / "events.json"
AGY_FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "antigravity" / "1.5" / "events.json"


def test_gemini_cli_and_antigravity_fixture_round_trips(tmp_path):
    gem = json.loads(GEM_FIXTURES.read_text(encoding="utf-8"))
    g_adapter = get_host_adapter("gemini-cli")
    g_ev = g_adapter.parse(gem["BeforeTool"], {"GEMINI_CLI_VERSION": "0.38.1"})
    assert g_ev.event == "pre_shell" and g_ev.command == 'git commit -m "feat: gem"'
    out_g, code_g = g_adapter.render(HookDecision(event="pre_shell", decision="deny", reason="SQLi"))
    assert code_g == 0 and json.loads(out_g)["decision"] == "deny"
    # AfterTool must not emit decision=deny
    out_after, _ = g_adapter.render(HookDecision(event="post_edit", decision="deny", reason="ignored"))
    assert out_after == ""

    agy = json.loads(AGY_FIXTURES.read_text(encoding="utf-8"))
    a_adapter = get_host_adapter("antigravity")
    a_ev = a_adapter.parse(agy["PreToolUse"], {"AGY_VERSION": "1.5.3"})
    assert a_ev.event == "pre_shell" and a_ev.command == "git push origin main"
    assert a_adapter.parse(agy["Stop_continuing"], {"AGY_VERSION": "1.5.3"}).loop_active is True
    stop_out, _ = a_adapter.render(HookDecision(event="turn_end", decision="followup", reason="Fix F1"))
    assert json.loads(stop_out)["decision"] == "continue"
    start_out, _ = a_adapter.render(HookDecision(event="session_start", decision="context", additional_context="open"))
    assert "injectSteps" in json.loads(start_out)

    assert detect_host("claude-code", gem["BeforeTool"], {"GEMINI_CLI_VERSION": "0.38.1"}) == "gemini-cli"
    assert detect_host("claude-code", agy["Stop_continuing"], {"AGY_VERSION": "1.5.3"}) == "antigravity"


def test_gemini_ms_timeouts_extension_hooks_and_antigravity_agents_hooks_json(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    enable_automation("commit-guard", tool="gemini-cli", scope="project", project_root=proj)
    gem_doc = json.loads((proj / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert gem_doc["hooks"]["BeforeTool"][0]["hooks"][0]["timeout"] >= 135000
    assert list_enabled_recipes("gemini-cli", project_root=proj) == {"commit-guard"}
    disable_automation("commit-guard", tool="gemini-cli", scope="project", project_root=proj)

    enable_automation("commit-guard", tool="antigravity", scope="project", project_root=proj)
    agy_doc = json.loads((proj / ".agents" / "hooks.json").read_text(encoding="utf-8"))
    assert agy_doc["hooks"]["PreToolUse"][0]["timeout"] >= 135
    assert list_enabled_recipes("antigravity", project_root=proj) == {"commit-guard"}

    ext_hooks = generate_gemini_extension_hooks_json()
    assert "BeforeTool" in ext_hooks["hooks"] and ext_hooks["hooks"]["BeforeTool"][0]["hooks"][0]["timeout"] >= 135000


def test_gemini_and_antigravity_adapter_recursion_guard(monkeypatch, tmp_path):
    for cls, bin_name, host_id in (
        (GeminiAdapter, "gemini", "gemini-cli"),
        (AntigravityAdapter, "agy", "antigravity"),
    ):
        adapter = cls()
        adapter.configure_automation_depth("1")
        seen_env = {}

        class _Proc:
            returncode = 0

            def communicate(self, input=None, timeout=None):
                return "", ""

        monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda _x, _b=bin_name: _b)
        monkeypatch.setattr(subprocess, "Popen", lambda cmd, _e=seen_env, _p=_Proc, **kw: (_e.update(kw.get("env") or {}) or _p()))
        adapter.run("review", workdir=tmp_path)
        assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"
        res = run_hook(recipe_id="commit-guard", host=host_id, stdin_text="{}", env=seen_env)
        assert res.exit_code == 0 and res.stdout == ""
