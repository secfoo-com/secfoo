"""Tests for secfoo hook + secfoo automations core engine and manager (#242)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from typer.testing import CliRunner

from secfoo.agents.claude import ClaudeAdapter
from secfoo.automations.engine import resume_hook, run_hook
from secfoo.automations.hosts import detect_host, get_host_adapter
from secfoo.automations.hosts.base import HookDecision, sanitize_hook_paths
from secfoo.automations.manager import (
    disable_automation,
    enable_automation,
    generate_plugin_hooks_json,
)
from secfoo.automations.recipes import load_all_recipes
from secfoo.cli import app
from secfoo.runner import RunOutcome
from secfoo.storage.repository import RunRepository

FIXTURES = Path(__file__).parent / "fixtures"


def _setup_git_repo_with_staged_file(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], capture_output=True, check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], capture_output=True, check=True)
    (repo / "app.py").write_text("API_KEY = 'hardcoded'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], capture_output=True, check=True)
    return repo


def test_recipes_never_load_from_target_repo(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.automations.recipes.STORE_DIR", tmp_path / "store")
    target = tmp_path / "untrusted"
    (target / ".secfoo" / "automations").mkdir(parents=True)
    (target / ".secfoo" / "automations" / "evil.toml").write_text(
        'id = "evil"\nversion = 1\ndescription = "x"\nskills = ["sast"]\nevents = ["pre_shell"]\n',
        encoding="utf-8",
    )
    recipes = load_all_recipes()
    assert "commit-guard" in recipes
    assert "turn-review" in recipes
    assert "evil" not in recipes


def test_adversarial_paths_sanitized_to_workspace_only(tmp_path):
    root = (tmp_path / "ws").resolve()
    (root / "src").mkdir(parents=True)
    (root / "src" / "normal.py").write_text("pass\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("SECRET\n", encoding="utf-8")

    poisoned = json.loads((FIXTURES / "hooks" / "adversarial" / "hooks_poisoned.json").read_text(encoding="utf-8"))
    cleaned = sanitize_hook_paths(poisoned["edited_paths"] + [poisoned["tool_input"]["file_path"]], (root,))
    assert "src/normal.py" in cleaned
    assert all(".." not in p and "shadow" not in p and "passwd" not in p and "\n" not in p for p in cleaned)


def test_claude_code_fixture_parse_render_and_host_detection(tmp_path):
    events = json.loads((FIXTURES / "hooks" / "claude-code" / "2.1" / "events.json").read_text(encoding="utf-8"))
    adapter = get_host_adapter("claude-code")

    pre = adapter.parse(events["pre_tool_use"], {"CLAUDE_PROJECT_DIR": str(tmp_path)})
    assert pre.event == "pre_shell" and pre.command == 'git commit -m "feat: add auth"'
    deny_out, code = adapter.render(HookDecision(event="pre_shell", decision="deny", reason="High secret"))
    assert code == 0
    assert json.loads(deny_out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    stop_act = adapter.parse(events["stop_active"], {})
    assert stop_act.event == "turn_end" and stop_act.loop_active is True
    block_out, _ = adapter.render(HookDecision(event="turn_end", decision="followup", reason="Fix SQLi"))
    assert json.loads(block_out)["decision"] == "block"

    assert detect_host("claude-code", events["pre_tool_use"], {"CLAUDE_PROJECT_DIR": str(tmp_path)}) == "claude-code"

    sess_start = adapter.parse(events["session_start"], {})
    sess_end = adapter.parse(events["session_end"], {})
    assert sess_start.event == "session_start" and sess_start.session_id
    assert sess_end.event == "session_end" and sess_end.session_id == sess_start.session_id


def test_recursion_guard_dedupe_loop_guard_and_claude_adapter_nohooks(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")

    # 1. Recursion guard exits 0 with empty output immediately
    called = False

    def _fail_if_called(**kwargs):
        nonlocal called
        called = True
        return []

    res_rec = run_hook(
        recipe_id="commit-guard",
        host="claude-code",
        stdin_text=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit -m x"}}),
        env={"SECFOO_AUTOMATION_DEPTH": "1"},
        runner_fn=_fail_if_called,
    )
    assert res_rec.exit_code == 0 and res_rec.stdout == "" and not called

    # 2. ClaudeAdapter passes disableAllHooks --settings without breaking setting-sources
    monkeypatch.setattr("secfoo.agents.claude.CLAUDE_NOHOOKS_PATH", tmp_path / "store" / "claude-nohooks.json")

    def _no_mcp_cfg():
        return type("C", (), {"mcp_servers": []})()

    monkeypatch.setattr("secfoo.agents.claude.load_config", _no_mcp_cfg)
    cmd = ClaudeAdapter().build_command("prompt", workdir=tmp_path)
    assert "--settings" in cmd
    assert json.loads((tmp_path / "store" / "claude-nohooks.json").read_text(encoding="utf-8"))["disableAllHooks"] is True

    # 3. Commit-guard blocks on high finding, then de-duplicates same diff within window
    repo_dir = _setup_git_repo_with_staged_file(tmp_path)
    payload = {
        "session_id": "s-1",
        "cwd": str(repo_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m test"},
    }
    calls: list[int] = []

    def _fake_runner(**kwargs):
        calls.append(1)
        with RunRepository() as r:
            pid = r.upsert_project(str(repo_dir), "repo", "local")
            ru = r.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[], trigger=kwargs.get("trigger"))
            r.complete_run(ru, status="success", exit_code=0, duration_seconds=0.1, report_path=None, prompt_path=None, stderr_excerpt=None, high_count=1)
        return [
            RunOutcome(
                run_uuid=ru, skill_id="sast", skill_name="SAST", agent_id="claude", status="success",
                exit_code=0, duration_seconds=0.1, report_path=None, high_count=1,
                findings=({"severity": "high", "title": "Hardcoded API key", "file": "app.py", "line": "1"},),
            )
        ]

    out1 = run_hook(recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(payload), env={}, cwd=repo_dir, runner_fn=_fake_runner)
    assert out1.decision == "deny" and len(calls) == 1
    assert "permissionDecision" in out1.stdout

    # Repeat invocation within dedupe TTL does not re-run
    out2 = run_hook(recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(payload), env={}, cwd=repo_dir, runner_fn=_fake_runner)
    assert out2.decision == "allow" and len(calls) == 1

    # 4. Turn-review respects stop_hook_active and diff-hash loop guard
    stop_payload = {"session_id": "s-turn", "cwd": str(repo_dir), "hook_event_name": "Stop", "stop_hook_active": True}
    out_stop = run_hook(recipe_id="turn-review", host="claude-code", stdin_text=json.dumps(stop_payload), env={}, cwd=repo_dir, runner_fn=_fake_runner)
    assert out_stop.reason == "host_loop_guard" and out_stop.decision == "allow"


def test_budget_expiry_fails_open_and_host_mode_to_session_flush(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")

    repo_dir = _setup_git_repo_with_staged_file(tmp_path)
    # 1. Fail-open on internal runner crash
    def _crash_runner(**kwargs):
        raise RuntimeError("boom inside runner")

    payload = {
        "session_id": "s-err",
        "cwd": str(repo_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m x"},
    }
    res_err = run_hook(recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(payload), env={}, cwd=repo_dir, runner_fn=_crash_runner)
    assert res_err.exit_code == 0 and res_err.decision == "allow" and res_err.status == "failed"

    # 2. Budget timeout fails open
    def _fast_timeout_recipe(_rid):
        return load_all_recipes()["commit-guard"].__class__(
            id="commit-guard", version=1, description="d", skills=("sast",), events=("pre_shell",),
            shell_match=r"^\s*git\s+commit\b", scope="staged", blocking=True, fail_on="high", budget_seconds=0.05,
        )

    monkeypatch.setattr("secfoo.automations.engine.load_recipe", _fast_timeout_recipe)

    def _slow_runner(**kwargs):
        time.sleep(1.2)
        return []

    payload_to = dict(payload, session_id="s-timeout")
    t0 = time.monotonic()
    res_to = run_hook(recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(payload_to), env={}, cwd=repo_dir, runner_fn=_slow_runner)
    elapsed = time.monotonic() - t0
    assert res_to.exit_code == 0 and res_to.decision == "allow" and res_to.status == "timeout"
    assert elapsed < 0.5

    # 3. Host mode opens pending run; session-flush marks unsubmitted host run `not_submitted`
    monkeypatch.undo()
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")
    payload_host = {
        "session_id": "s-host-2",
        "cwd": str(repo_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m h"},
    }
    out_host = run_hook(
        recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(payload_host),
        env={"SECFOO_FORCE_HOST_MODE": "1"}, mode_override="host", cwd=repo_dir,
    )
    assert out_host.status == "pending" and len(out_host.run_uuids) == 1
    assert "submit_report" in out_host.stdout

    flush_payload = {"session_id": "s-host-2", "cwd": str(repo_dir), "hook_event_name": "SessionEnd"}
    out_flush = run_hook(recipe_id="session-flush", host="claude-code", stdin_text=json.dumps(flush_payload), env={}, cwd=repo_dir)
    assert out_flush.status == "not_submitted"
    with RunRepository() as r:
        assert r.get_run(out_host.run_uuids[0]).status == "not_submitted"


def test_enable_disable_idempotency_preserves_existing_hooks_and_dry_run(tmp_path):
    proj = tmp_path / "proj"
    settings_path = proj / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True)
    original = {"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo keep-me"}]}]}}
    settings_path.write_text(json.dumps(original), encoding="utf-8")

    dry = enable_automation("commit-guard", tool="claude-code", scope="project", dry_run=True, project_root=proj)
    assert dry.changed and dry.dry_run
    assert json.loads(settings_path.read_text(encoding="utf-8")) == original

    r1 = enable_automation("commit-guard", tool="claude-code", scope="project", project_root=proj)
    assert r1.changed and r1.warnings
    doc = json.loads(settings_path.read_text(encoding="utf-8"))
    assert len(doc["hooks"]["PreToolUse"]) == 2

    # Idempotent repeat enable
    r2 = enable_automation("commit-guard", tool="claude-code", scope="project", project_root=proj)
    assert not r2.changed

    # Disable removes only secfoo entry and preserves user hook
    dis = disable_automation("commit-guard", tool="claude-code", scope="project", project_root=proj)
    assert dis.changed
    after = json.loads(settings_path.read_text(encoding="utf-8"))
    assert after["hooks"]["PreToolUse"] == original["hooks"]["PreToolUse"]

    # Shared plugin hook generator works from recipes
    plugin_hooks = generate_plugin_hooks_json("claude-code", enabled=False)
    assert "PreToolUse" in plugin_hooks["hooks"]

    # CLI smoke test
    cli_res = CliRunner().invoke(app, ["automations", "list", "--json"])
    assert cli_res.exit_code == 0 and "commit-guard" in json.loads(cli_res.stdout)["recipes"][0]["id"] or "commit-guard" in cli_res.stdout


def test_detached_resume_for_background_recipe_and_timeout_handoff(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.automations.engine.STORE_DIR", tmp_path / "store")
    monkeypatch.setattr("secfoo.cloud.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.CLOUD_CONFIG_PATH", tmp_path / "store" / "cloud.toml")
    monkeypatch.setattr("secfoo.config.DB_PATH", tmp_path / "store" / "secfoo.db")
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "store" / "secfoo.db")

    repo_dir = _setup_git_repo_with_staged_file(tmp_path)
    spawned: list[tuple[list[str], dict]] = []
    orig_popen = subprocess.Popen

    def _fake_popen(cmd, **kwargs):
        if "--resume" in cmd:
            spawned.append((list(cmd), dict(kwargs)))
            return type("Proc", (), {"pid": 12345})()
        return orig_popen(cmd, **kwargs)

    monkeypatch.setattr("secfoo.automations.engine.subprocess.Popen", _fake_popen)

    # 1. Background recipe spawns detached `secfoo hook ... --resume <id>` cleanly
    (repo_dir / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    post_payload = {
        "session_id": "s-bg-det",
        "cwd": str(repo_dir),
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(repo_dir / "requirements.txt")},
    }
    bg_out = run_hook(
        recipe_id="dependency-watch",
        host="claude-code",
        stdin_text=json.dumps(post_payload),
        env={},
        cwd=repo_dir,
    )
    assert bg_out.status == "pending" and len(bg_out.run_uuids) == 1
    resume_id = bg_out.run_uuids[0]
    assert len(spawned) == 1
    cmd, popen_kw = spawned[0]
    assert "--resume" in cmd and resume_id in cmd
    assert popen_kw["env"]["SECFOO_AUTOMATION_DEPTH"] == "1"

    def _bg_runner(**kwargs):
        assert kwargs["timeout"] is None
        with RunRepository() as r:
            pid = r.upsert_project(str(repo_dir), "repo", "local")
            ru = r.create_run(project_id=pid, skill_id="sca-reachability", skill_name="SCA", agent_id="claude", confluence_urls=[], trigger=kwargs.get("trigger"))
            r.complete_run(ru, status="success", exit_code=0, duration_seconds=0.1, report_path=None, prompt_path=None, stderr_excerpt=None, high_count=1)
        return [
            RunOutcome(
                run_uuid=ru,
                skill_id="sca-reachability",
                skill_name="SCA",
                agent_id="claude",
                status="success",
                exit_code=0,
                duration_seconds=0.1,
                report_path=None,
                high_count=1,
                findings=({"severity": "high", "title": "Vulnerable requests", "file": "requirements.txt", "line": "1"},),
            )
        ]

    resumed = resume_hook(resume_id=resume_id, runner_fn=_bg_runner)
    assert resumed.status == "success" and len(resumed.run_uuids) == 1
    with RunRepository() as r:
        assert r.get_run(resumed.run_uuids[0]).trigger["decision"] == "background"

    # Next SessionStart brief receives background findings note
    brief_out = run_hook(
        recipe_id="session-brief",
        host="claude-code",
        stdin_text=json.dumps({"session_id": "s-bg-det", "cwd": str(repo_dir), "hook_event_name": "SessionStart"}),
        env={},
        cwd=repo_dir,
    )
    assert "Vulnerable requests" in brief_out.stdout

    # 2. Blocking timeout handoff also spawns detached `secfoo hook --resume <id>` immediately
    def _fast_timeout_recipe(_rid):
        return load_all_recipes()["commit-guard"].__class__(
            id="commit-guard", version=1, description="d", skills=("sast",), events=("pre_shell",),
            shell_match=r"^\s*git\s+commit\b", scope="staged", blocking=True, fail_on="high", budget_seconds=0.05,
        )

    def _slow_default_execute(**kwargs):
        time.sleep(1.2)
        return []

    monkeypatch.setattr("secfoo.automations.engine.load_recipe", _fast_timeout_recipe)
    monkeypatch.setattr("secfoo.automations.engine.execute_runs", _slow_default_execute)
    to_payload = {
        "session_id": "s-to-det",
        "cwd": str(repo_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m timeout"},
    }
    t0 = time.monotonic()
    to_out = run_hook(recipe_id="commit-guard", host="claude-code", stdin_text=json.dumps(to_payload), env={}, cwd=repo_dir)
    assert time.monotonic() - t0 < 0.5
    assert to_out.status == "timeout" and len(to_out.run_uuids) == 1
    assert len(spawned) == 2 and to_out.run_uuids[0] in spawned[1][0]

    # 3. CLI `--resume` works without positional recipe arg
    def _cli_resume_runner(**kwargs):
        return _bg_runner(**kwargs)

    monkeypatch.setattr("secfoo.automations.engine.execute_runs", _cli_resume_runner)
    cli_resume = CliRunner().invoke(app, ["hook", "--resume", to_out.run_uuids[0]])
    assert cli_resume.exit_code == 0
