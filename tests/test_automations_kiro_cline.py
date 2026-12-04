"""Tests for Kiro and Cline hook adapters and File Save debouncing (#251)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    list_enabled_recipes,
    target_config_path,
)
from secfoo.runner import RunOutcome
from secfoo.storage.repository import RunRepository

KIRO_FIXTURES = Path(__file__).parent / "fixtures" / "hooks" / "kiro" / "3.4" / "events.json"
CLINE_FIXTURES = Path(__file__).parent / "fixtures" / "hooks" / "cline" / "1.0" / "events.json"


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], capture_output=True, check=True)
    return repo


def test_kiro_parse_render_and_enable_disable(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    events = json.loads(KIRO_FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("kiro")

    pre = adapter.parse(events["pre_tool_use"], {})
    assert pre.host == "kiro"
    assert pre.event == "pre_shell"
    assert pre.command == 'git commit -m "feat: kiro"'
    assert pre.host_version == "3.4.0"

    fs1 = adapter.parse(events["file_save_manifest"], {})
    fs2 = adapter.parse(events["post_file_save_alias"], {})
    assert fs1.event == "file_save" and fs1.edited_paths == ("package.json",)
    assert fs2.event == "file_save" and fs2.edited_paths == ("docs/architecture.md",)

    out_deny, code_deny = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="Blocked"))
    assert code_deny == 2 and json.loads(out_deny)["decision"] == "deny"

    out_ctx, code_ctx = adapter.render(HookDecision(event="file_save", decision="context", additional_context="Vuln found"))
    assert code_ctx == 0 and out_ctx == "Vuln found"

    assert detect_host("claude-code", events["file_save_manifest"], {}) == "kiro"

    res = enable_automation("dependency-watch", tool="kiro", scope="project", project_root=tmp_path)
    hook_file = tmp_path / ".kiro" / "hooks" / "secfoo-dependency-watch.json"
    assert res.target_path == hook_file.resolve()
    doc = json.loads(hook_file.read_text(encoding="utf-8"))
    assert doc["version"] == "v1"
    assert doc["hooks"][0]["trigger"] == "File Save"
    assert "package.json" in doc["hooks"][0]["matcher"]
    assert "dependency-watch" in list_enabled_recipes("kiro", project_root=tmp_path)

    # CLI V3 user scope writes ~/.kiro/hooks/
    assert target_config_path("kiro", scope="user", project_root=tmp_path) == (tmp_path / ".kiro" / "hooks").resolve()

    dis = disable_automation("dependency-watch", tool="kiro", scope="project", project_root=tmp_path)
    assert dis.changed is True and not hook_file.exists()


def test_cline_payload_variants_render_and_enable_disable(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    events = json.loads(CLINE_FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("cline")

    p1 = adapter.parse(events["post_tool_use_official_toolName"], {})
    p2 = adapter.parse(events["post_tool_use_mirror_tool"], {})
    assert p1.tool_name == "write_to_file" and p1.session_id == "cline-task-01"
    assert p2.tool_name == "replace_in_file" and p2.edited_paths == ("requirements.txt",)
    assert detect_host("claude-code", events["task_complete"], {}) == "cline"

    deny_out, deny_code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="Secret in diff"))
    assert deny_code == 0
    assert json.loads(deny_out)["cancel"] is True

    ctx_out, ctx_code = adapter.render(HookDecision(event="post_edit", decision="context", additional_context="CVE found"))
    assert ctx_code == 0
    assert json.loads(ctx_out) == {"cancel": False, "contextModification": "CVE found"}

    res = enable_automation("commit-guard", tool="cline", scope="project", project_root=tmp_path)
    hook_script = tmp_path / ".clinerules" / "hooks" / "PreToolUse"
    assert res.target_path == hook_script.resolve()
    assert hook_script.is_file()
    assert any("Hooks" in w for w in res.warnings)
    assert "commit-guard" in list_enabled_recipes("cline", project_root=tmp_path)

    dis = disable_automation("commit-guard", tool="cline", scope="project", project_root=tmp_path)
    assert dis.changed is True and not hook_script.exists()


def test_kiro_file_save_debounce_by_path_set_and_host_attribution(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.automations.engine.FILE_SAVE_DEBOUNCE_SECONDS", 60.0)

    repo = _init_repo(tmp_path)
    pkg = repo / "package.json"
    pkg.write_text('{"dependencies": {"lodash": "4.17.15"}}\n', encoding="utf-8")

    calls = 0

    def _fake_runner(**kwargs):
        nonlocal calls
        calls += 1
        with RunRepository() as repo_db:
            pid = repo_db.upsert_project(str(repo), "repo", "local")
            ru = repo_db.create_run(
                project_id=pid,
                skill_id="sca",
                skill_name="SCA",
                agent_id="kiro",
                confluence_urls=[],
                trigger=kwargs.get("trigger"),
            )
            repo_db.complete_run(
                ru, status="success", exit_code=0, duration_seconds=0.1,
                report_path=None, prompt_path=None, stderr_excerpt=None, high_count=1,
            )
        return [
            RunOutcome(
                run_uuid=ru, skill_id="sca", skill_name="SCA", agent_id="kiro", status="success",
                exit_code=0, duration_seconds=0.1, report_path=None, high_count=1,
                findings=({"severity": "high", "title": "lodash prototype pollution", "file": "package.json"},),
            )
        ]

    payload = {
        "kiro_version": "3.4.0",
        "trigger": "File Save",
        "sessionId": "kiro-save-1",
        "workspaceRoot": str(repo),
        "filePath": "package.json",
    }

    out1 = run_hook(
        recipe_id="dependency-watch",
        host="kiro",
        stdin_text=json.dumps(payload),
        env={"SECFOO_HOOK_SYNC": "1"},
        cwd=repo,
        runner_fn=_fake_runner,
    )
    assert out1.host == "kiro" and calls == 1
    with RunRepository() as repo_db:
        assert repo_db.get_run(out1.run_uuids[0]).trigger["host"] == "kiro"

    # Modify file bytes between saves — still debounced for same path set within window
    pkg.write_text('{"dependencies": {"lodash": "4.17.20"}}\n', encoding="utf-8")
    out2 = run_hook(
        recipe_id="dependency-watch",
        host="kiro",
        stdin_text=json.dumps(payload),
        env={"SECFOO_HOOK_SYNC": "1"},
        cwd=repo,
        runner_fn=_fake_runner,
    )
    assert out2.status == "skipped" and out2.reason == "debounced" and calls == 1
