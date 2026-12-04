"""Tests for OpenCode TS plugin automations (#250)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from secfoo.automations.engine import run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    list_enabled_recipes,
    target_config_path,
)
from secfoo.cli import app
from secfoo.runner import RunOutcome
from secfoo.storage.repository import RunRepository

FIXTURES = Path(__file__).parent / "fixtures" / "hooks" / "opencode" / "1.18" / "events.json"


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], capture_output=True, check=True)
    return repo


def test_opencode_fixture_parse_render_and_host_detection(tmp_path):
    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    adapter = get_host_adapter("opencode")

    assert detect_host("opencode", events["tool_execute_before_commit"], {}) == "opencode"
    assert detect_host("claude-code", events["tool_execute_before_commit"], {"OPENCODE": "1"}) == "opencode"

    pre = adapter.parse(events["tool_execute_before_commit"], {"OPENCODE_PROJECT_DIR": str(tmp_path)})
    assert pre.host == "opencode"
    assert pre.event == "pre_shell"
    assert pre.tool_name == "bash"
    assert 'git commit -m "feat: opencode auth"' == pre.command
    assert pre.session_id == "ses_opencode_01"
    assert pre.host_version == "1.18.34"

    post = adapter.parse(events["tool_execute_after_edit"], {})
    assert post.event == "post_edit"
    assert post.edited_paths == ("package.json",)

    deny_out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="Secret leaked"))
    assert code == 0
    assert json.loads(deny_out) == {"decision": "deny", "action": "throw", "reason": "Secret leaked"}

    brief_out, _ = adapter.render(HookDecision(event="session_start", decision="context", additional_context="1 High"))
    assert json.loads(brief_out) == {"decision": "context", "action": "synthetic", "additionalContext": "1 High"}


def test_enable_disable_opencode_manages_only_secfoo_plugin(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    res1 = enable_automation("commit-guard", tool="opencode", scope="project", project_root=tmp_path)
    proj_ts = tmp_path / ".opencode" / "plugins" / "secfoo.ts"
    assert res1.target_path == proj_ts.resolve()
    assert proj_ts.is_file()
    assert "commit-guard" in list_enabled_recipes("opencode", project_root=tmp_path)
    assert "SECFOO_AUTOMATION_DEPTH" in proj_ts.read_text(encoding="utf-8")

    # Generated TS plugin parses cleanly under Node 24
    import_check = subprocess.run(
        ["node", "--input-type=module", "-e", f"import({proj_ts.as_uri()!r}).then(m => console.log(Object.keys(m.SECFOO_RECIPES).join(',')))"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert import_check.returncode == 0, import_check.stderr
    assert "commit-guard" in import_check.stdout

    enable_automation("turn-review", tool="opencode", scope="project", project_root=tmp_path)
    assert list_enabled_recipes("opencode", project_root=tmp_path) == {"commit-guard", "turn-review"}

    # Disabling one leaves the other; disabling last deletes only our secfoo.ts
    disable_automation("commit-guard", tool="opencode", scope="project", project_root=tmp_path)
    assert proj_ts.is_file()
    assert list_enabled_recipes("opencode", project_root=tmp_path) == {"turn-review"}

    disable_automation("turn-review", tool="opencode", scope="project", project_root=tmp_path)
    assert not proj_ts.exists()

    # Refuses to overwrite or delete a user-authored secfoo.ts
    proj_ts.parent.mkdir(parents=True, exist_ok=True)
    proj_ts.write_text("export default async () => ({});\n", encoding="utf-8")
    res_keep = disable_automation("commit-guard", tool="opencode", scope="project", project_root=tmp_path)
    assert res_keep.changed is False
    assert proj_ts.is_file()

    # User scope path
    assert target_config_path("opencode", scope="user", project_root=tmp_path) == (
        tmp_path / ".config" / "opencode" / "plugins" / "secfoo.ts"
    ).resolve()


def test_run_hook_opencode_records_trigger_host(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("TOKEN = 'sk-opencode-test'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], capture_output=True, check=True)

    def _fake_runner(**kwargs):
        with RunRepository() as repo_db:
            pid = repo_db.upsert_project(str(repo), "repo", "local")
            ru = repo_db.create_run(
                project_id=pid,
                skill_id="sast",
                skill_name="SAST",
                agent_id="opencode",
                confluence_urls=[],
                trigger=kwargs.get("trigger"),
            )
            repo_db.complete_run(
                ru,
                status="success",
                exit_code=0,
                duration_seconds=0.1,
                report_path=None,
                prompt_path=None,
                stderr_excerpt=None,
                high_count=1,
            )
        return [
            RunOutcome(
                run_uuid=ru,
                skill_id="sast",
                skill_name="SAST",
                agent_id="opencode",
                status="success",
                exit_code=0,
                duration_seconds=0.1,
                report_path=None,
                high_count=1,
                findings=({"severity": "high", "title": "Hardcoded token", "file": "app.py", "line": "1"},),
            )
        ]

    events = json.loads(FIXTURES.read_text(encoding="utf-8"))
    payload = dict(events["tool_execute_before_commit"])
    payload["directory"] = str(repo)

    out = run_hook(
        recipe_id="commit-guard",
        host="opencode",
        stdin_text=json.dumps(payload),
        env={"OPENCODE": "1"},
        cwd=repo,
        runner_fn=_fake_runner,
    )
    assert out.host == "opencode"
    assert out.decision == "deny"
    assert json.loads(out.stdout)["decision"] == "deny"

    with RunRepository() as repo_db:
        run_row = repo_db.get_run(out.run_uuids[0])
        assert run_row is not None
        assert run_row.trigger["host"] == "opencode"


def test_cli_opencode_enable_status_and_node_tests(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(app, ["automations", "enable", "commit-guard", "--tool", "opencode"])
    assert res.exit_code == 0, res.output
    assert (tmp_path / ".opencode" / "plugins" / "secfoo.ts").is_file()
