"""Tests for OpenAI Codex trusted hooks, async PostToolUse, and doctor checks (#246)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.agents.codex import CodexAdapter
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
FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "codex" / "0.172" / "events.json"


def test_codex_fixture_events_round_trip_and_detection(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("codex")
    env = {"CODEX_HOME": str(tmp_path)}
    assert detect_host("codex", events["PreToolUse"], env) == "codex"

    pre = adapter.parse(events["PreToolUse"], env)
    assert pre.event == "pre_shell" and pre.host_version == "0.172.0"
    deny_out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="High finding"))
    assert code == 0 and json.loads(deny_out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    for ev_key, expected in (
        ("PostToolUse", "post_edit"),
        ("Stop", "turn_end"),
        ("SessionStart", "session_start"),
        ("SessionEnd", "session_end"),
    ):
        assert adapter.parse(events[ev_key], env).event == expected


def test_codex_enable_writes_hooks_json_warns_trust_and_doctor_checks_toml(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex_home"))
    proj = tmp_path / "proj"
    proj.mkdir()

    res = enable_automation("commit-guard", tool="codex", scope="project", project_root=proj)
    assert any("trust" in w.lower() for w in res.warnings)
    hooks_file = proj / ".codex" / "hooks.json"
    doc = json.loads(hooks_file.read_text(encoding="utf-8"))
    assert "--dangerously-bypass-hook-trust" not in json.dumps(doc)
    assert list_enabled_recipes("codex", project_root=proj) == {"commit-guard"}

    enable_automation("dependency-watch", tool="codex", scope="project", project_root=proj)
    enable_automation("session-flush", tool="codex", scope="project", project_root=proj)
    doc2 = json.loads(hooks_file.read_text(encoding="utf-8"))
    assert doc2["hooks"]["PostToolUse"][0]["hooks"][0]["async"] is True
    assert doc2["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"] <= 3

    # Mixed [hooks] in config.toml and disabled features warning in doctor
    (proj / ".codex" / "config.toml").write_text("[features]\nhooks = false\n[hooks]\n", encoding="utf-8")
    diag = run_doctor(tool="codex", project_root=proj)[0]
    assert any("config.toml" in w for w in diag["warnings"])

    disable_automation("commit-guard", tool="codex", scope="project", project_root=proj)
    assert "PreToolUse" not in json.loads(hooks_file.read_text(encoding="utf-8"))["hooks"]


def test_codex_exec_nested_recursion_guard(monkeypatch, tmp_path):
    adapter = CodexAdapter()
    adapter.configure_automation_depth("1")
    seen_env = {}

    class _Proc:
        returncode = 0

        def communicate(self, input=None, timeout=None):
            return "", ""

    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda x: "codex")
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda cmd, **kw: (seen_env.update(kw.get("env") or {}) or _Proc()),
    )
    adapter.run("review", workdir=tmp_path)
    assert seen_env.get("SECFOO_AUTOMATION_DEPTH") == "1"
    res = run_hook(
        recipe_id="commit-guard",
        host="codex",
        stdin_text='{"hook_event_name":"PreToolUse","tool_input":{"command":"git commit"}}',
        env=seen_env,
    )
    assert res.exit_code == 0 and res.stdout == ""
