"""Tests for Devin Local hooks and Cloud Automations (#248)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.agents.devin import DevinAdapter
from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    list_enabled_recipes,
    run_doctor,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "devin" / "1.0" / "events.json"


def test_devin_fixtures_exit_2_block_and_claude_override(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("devin")
    env = {"DEVIN_SESSION_ID": "devin-sess-1", "CLAUDE_PROJECT_DIR": str(tmp_path)}
    assert detect_host("claude-code", events["PreToolUse"], env) == "devin"

    pre = adapter.parse(events["PreToolUse"], env)
    assert pre.event == "pre_shell"
    out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="Blocked secret"))
    assert code == 2 and "Blocked secret" in out

    stop_out, stop_code = adapter.render(HookDecision(event="turn_end", decision="followup", reason="Fix finding"))
    assert stop_code == 0 and json.loads(stop_out)["decision"] == "block"


def test_devin_hooks_v1_json_layout_claude_overlap_warning_and_doctor(tmp_path):
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text('{"hooks":{}}\n', encoding="utf-8")
    (proj / ".windsurf").mkdir()
    (proj / ".windsurf" / "hooks.json").write_text("{}", encoding="utf-8")

    res = enable_automation("commit-guard", tool="devin", scope="project", project_root=proj)
    assert any(".claude/settings.json" in w for w in res.warnings)
    doc = json.loads((proj / ".devin" / "hooks.v1.json").read_text(encoding="utf-8"))
    # Top-level event keys (no nested "hooks" wrapper in hooks.v1.json)
    assert "PreToolUse" in doc and "hooks" not in doc
    assert doc["PreToolUse"][0]["hooks"][0]["timeout"] >= 135
    assert list_enabled_recipes("devin", project_root=proj) == {"commit-guard"}

    diag = run_doctor(tool="devin", project_root=proj)[0]
    assert any("Restricted Mode" in w for w in diag["warnings"])
    assert any("windsurf" in w.lower() for w in diag["warnings"])

    disable_automation("commit-guard", tool="devin", scope="project", project_root=proj)
    assert list_enabled_recipes("devin", project_root=proj) == set()


def test_devin_adapter_recursion_guard_and_templates(monkeypatch, tmp_path):
    assert (ROOT / "examples" / "automations" / "devin" / "automations.yaml").is_file()
    assert (ROOT / "docs" / "automations-devin.md").is_file()

    adapter = DevinAdapter()
    adapter.configure_automation_depth("1")
    seen_env = {}

    class _Proc:
        returncode = 0

        def communicate(self, input=None, timeout=None):
            return "", ""

    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda x: "devin")
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: (seen_env.update(kw.get("env") or {}) or _Proc()))
    adapter.run("review", workdir=tmp_path)
    assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"
    hook_res = run_hook(recipe_id="commit-guard", host="devin", stdin_text="{}", env=seen_env)
    assert hook_res.exit_code == 0 and hook_res.stdout == ""
