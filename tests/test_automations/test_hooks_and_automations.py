"""Tests for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from secfoo import runner as secfoo_runner
from secfoo.automations.engine import DelegateOutcome, execute_hook
from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import (
    disable_recipe,
    doctor_automations,
    enable_recipe,
    status_automations,
)
from secfoo.automations.recipes import Recipe, load_recipes
from secfoo.cli import app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "hooks"
runner = CliRunner()


def test_builtin_recipes_load_and_never_from_repo(tmp_path: Path):
    recipes = load_recipes(user_dir=tmp_path / "empty-user")
    assert "commit-guard" in recipes
    assert "secret-on-edit" in recipes
    assert "pr-security-review" in recipes
    assert recipes["commit-guard"].matches_shell("git commit -m 'ok'")
    assert not recipes["commit-guard"].matches_shell("ls -la")


@pytest.mark.parametrize(
    ("host", "fixture_rel", "expected_key"),
    [
        ("claude", "claude/v1/pre_shell.json", "hookSpecificOutput"),
        ("cursor", "cursor/v1/pre_shell.json", "permission"),
    ],
)
def test_recorded_stdin_fixtures_parse_and_render_roundtrip(
    host: str, fixture_rel: str, expected_key: str
):
    raw = (FIXTURES / fixture_rel).read_text(encoding="utf-8")
    payload = json.loads(raw)
    event = parse_for_host(host, payload, {})
    assert event.event == "pre_shell"
    assert "git commit" in event.command

    out, code = render_for_host(
        host,
        HookResult(decision="deny", event="pre_shell", reason="secret detected"),
    )
    assert code == 0
    rendered = json.loads(out)
    assert expected_key in rendered


def test_host_mismatch_recursion_loop_dedup_nonblocking_budget_and_fail_open(tmp_path: Path):
    claude_stdin = (FIXTURES / "claude" / "v1" / "pre_shell.json").read_text(encoding="utf-8")
    calls: list[str] = []

    def failing_scan(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        return DelegateOutcome(passed=False, findings_count=1, summary="AWS key found")

    # 1. Explicit --host claude stays authoritative even when CURSOR_VERSION is set (no warning, no adapter switch)
    out, code, warn = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CURSOR_VERSION": "1.2.3"},
        dedup_dir=tmp_path / "dedup1",
        delegate_fn=failing_scan,
    )
    assert code == 0
    assert warn is None
    assert "hookSpecificOutput" in json.loads(out)
    assert len(calls) == 1

    # 2. Deduplication: second call with identical recipe/session/diff skips scan
    execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"CURSOR_VERSION": "1.2.3"},
        dedup_dir=tmp_path / "dedup1",
        delegate_fn=failing_scan,
    )
    assert len(calls) == 1

    # 3. Recursion guard: SECFOO_HOOK_ACTIVE=1 skips scan
    out3, _, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={"SECFOO_HOOK_ACTIVE": "1"},
        dedup_dir=tmp_path / "dedup2",
        delegate_fn=failing_scan,
    )
    assert out3 == ""
    assert len(calls) == 1

    # 4. Loop guard: stop_hook_active=true returns continue without scanning
    stop_payload = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True})
    execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stop_payload,
        env={},
        dedup_dir=tmp_path / "dedup3",
        delegate_fn=failing_scan,
    )
    assert len(calls) == 1

    # 5. Non-blocking budget expiry: returns immediately (<0.3s) and spawns detached background scan
    user_recipes = tmp_path / "user-recipes"
    user_recipes.mkdir()
    (user_recipes / "fast-timeout.toml").write_text(
        'id = "fast-timeout"\nversion = 1\nevents = ["pre_shell"]\nbudget_seconds = 0\nskills = ["sast"]\n',
        encoding="utf-8",
    )

    def slow_scan(_recipe: Recipe, _event, _files) -> DelegateOutcome:
        time.sleep(0.8)
        return DelegateOutcome(passed=True)

    with patch("secfoo.automations.engine._spawn_background_scan") as spawn_mock:
        started = time.monotonic()
        out5, _, _ = execute_hook(
            "fast-timeout",
            declared_host="claude",
            stdin_text=claude_stdin,
            env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
            user_recipes_dir=user_recipes,
            dedup_dir=tmp_path / "dedup4",
            delegate_fn=slow_scan,
        )
        elapsed = time.monotonic() - started
    assert elapsed < 0.4
    assert spawn_mock.called
    assert "background" in out5

    # 6. Fail-open on malformed JSON stdin
    out6, code6, warn6 = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text="{not valid json",
        dedup_dir=tmp_path / "dedup5",
    )
    assert code6 == 0
    assert out6 == ""
    assert warn6 is not None


def test_default_delegate_runner_executes_runner_and_blocks_on_findings(tmp_path: Path):
    from secfoo.automations.engine import _default_delegate_runner
    from secfoo.automations.recipes import get_recipe

    recipe = get_recipe("secret-on-edit", user_dir=tmp_path / "none")
    assert recipe is not None
    event = parse_for_host(
        "claude",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": str(tmp_path / "app.py")},
            "cwd": str(tmp_path),
            "session_id": "sess-real-runner",
        },
        {},
    )
    fake_outcome = SimpleNamespace(
        status="success",
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
    )
    with patch.object(secfoo_runner, "execute_runs", return_value=[fake_outcome]) as run_mock:
        res = _default_delegate_runner(recipe, event, [str(tmp_path / "app.py")], agent_id="codex")
    assert res.passed is False
    assert res.findings_count == 1
    assert "1 medium+ issue(s)" in res.summary
    assert run_mock.call_args.kwargs["agent_id"] == "codex"


@pytest.mark.parametrize("bad_status", ["failed", "timeout", "binary_not_found", "not_configured"])
def test_incomplete_run_status_warns_instead_of_reporting_clean(tmp_path: Path, bad_status: str):
    from secfoo.automations.engine import _evaluate_outcomes
    from secfoo.automations.recipes import get_recipe

    recipe = get_recipe("commit-guard", user_dir=tmp_path / "none")
    assert recipe is not None
    outcome = _evaluate_outcomes(
        [{"status": bad_status, "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}}],
        recipe,
        ["app.py"],
    )
    assert outcome.passed is False
    assert outcome.incomplete is True
    assert f"secfoo scan did not complete: {bad_status}" in outcome.summary


def test_agent_resolution_uses_cli_recipe_and_config_default(tmp_path: Path, monkeypatch):
    from secfoo.automations.engine import _resolve_hook_agent

    r_default = Recipe(id="r1", version=1, description="", skills=("sast",), events=("pre_shell",))
    r_custom = Recipe(id="r2", version=1, description="", skills=("sast",), events=("pre_shell",), agent="cursor")
    monkeypatch.setattr("secfoo.settings.load_config", lambda: SimpleNamespace(defaults=SimpleNamespace(agent="gemini")))

    assert _resolve_hook_agent(r_default, None) == "gemini"
    assert _resolve_hook_agent(r_custom, None) == "cursor"
    assert _resolve_hook_agent(r_custom, "claude") == "claude"


def test_hook_without_a_configured_default_agent_runs_claude(tmp_path: Path, monkeypatch):
    # No config.toml (or one without [defaults].agent) must fall back to claude,
    # like `secfoo run` does, not hand `--agent None` to the detached run.
    from secfoo.settings import Defaults, SecfooConfig

    monkeypatch.setattr("secfoo.settings.load_config", lambda: SecfooConfig(defaults=Defaults(), mcp_servers=[]))
    spawned: list[list[str]] = []

    def fake_spawn(argv, *, stdout_target):
        spawned.append(argv)

    monkeypatch.setattr("secfoo.automations.engine._spawn_detached_process", fake_spawn)
    stdin = json.dumps(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": str(tmp_path / "app.py")},
            "cwd": str(tmp_path),
            "session_id": "s-default-agent",
        }
    )
    _, _, warning = execute_hook(
        "secret-on-edit",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        user_recipes_dir=tmp_path / "none",
        dedup_dir=tmp_path / "dedup",
    )

    assert warning is None
    assert len(spawned) == 1
    argv = spawned[0]
    assert argv[argv.index("--agent") + 1] == "claude"


def test_staged_files_returns_non_ascii_names_unquoted(tmp_path: Path):
    import subprocess

    from secfoo.automations.engine import _staged_files

    for name in ("café.py", "plain.py"):
        (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
    for args in (["init", "-q"], ["config", "core.quotePath", "true"], ["add", "."]):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    assert sorted(_staged_files(str(tmp_path))) == ["café.py", "plain.py"]


def test_subprocess_timeout_returns_immediately_without_blocking_interpreter(tmp_path: Path):
    import subprocess
    import sys

    from secfoo.automations.engine import _run_subprocess_with_budget

    recipe = Recipe(
        id="slow",
        version=1,
        description="",
        skills=("sast",),
        events=("pre_shell",),
        budget_seconds=0,
    )
    started = time.monotonic()
    with patch(
        "secfoo.automations.engine._build_detached_run_argv",
        return_value=[sys.executable, "-c", "import time; time.sleep(3)"],
    ):
        outcome, timed_out = _run_subprocess_with_budget(
            recipe, str(tmp_path), ["a.py"], agent_id="claude", budget_seconds=0.15
        )
    elapsed = time.monotonic() - started
    assert timed_out is True
    assert outcome is None
    assert elapsed < 1.0
    # Verify a child Python process running execute_hook exits immediately too (no atexit thread join)
    script = (
        "import sys, time; from unittest.mock import patch; "
        "from secfoo.automations.engine import _run_subprocess_with_budget; "
        "from secfoo.automations.recipes import Recipe; "
        "r = Recipe(id='s', version=1, description='', skills=('sast',), events=('pre_shell',), budget_seconds=0); "
        "p = patch('secfoo.automations.engine._build_detached_run_argv', return_value=[sys.executable, '-c', 'import time; time.sleep(3)']); "
        "p.start(); _run_subprocess_with_budget(r, '.', ['a.py'], agent_id='claude', budget_seconds=0.1); p.stop()"
    )
    t0 = time.monotonic()
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0, proc.stderr
    assert (time.monotonic() - t0) < 1.5


def test_automations_enable_disable_idempotent_dry_run_and_cli(tmp_path: Path):
    claude_cfg = tmp_path / ".claude" / "settings.json"
    claude_cfg.parent.mkdir(parents=True)
    claude_cfg.write_text(json.dumps({"unrelatedKey": "keep-me"}), encoding="utf-8")

    # Dry-run writes nothing
    dry = enable_recipe("commit-guard", host="claude", project_dir=tmp_path, dry_run=True)
    assert dry.changed is True
    assert "hooks" not in json.loads(claude_cfg.read_text(encoding="utf-8"))

    # Enable is idempotent and preserves unrelated keys
    first = enable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    second = enable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    assert first.changed is True
    assert second.changed is False
    saved = json.loads(claude_cfg.read_text(encoding="utf-8"))
    assert saved["unrelatedKey"] == "keep-me"
    assert len(saved["hooks"]["PreToolUse"]) == 1

    assert len(status_automations(tmp_path)) == 1
    assert doctor_automations(tmp_path) == []

    # Disable removes only secfoo hook
    dis = disable_recipe("commit-guard", host="claude", project_dir=tmp_path)
    assert dis.changed is True
    assert status_automations(tmp_path) == []
    assert json.loads(claude_cfg.read_text(encoding="utf-8"))["unrelatedKey"] == "keep-me"

    # CLI smoke test
    res = runner.invoke(app, ["automations", "list"])
    assert res.exit_code == 0
    assert "commit-guard" in res.output


def test_detached_run_passes_changed_files_as_a_file_the_cli_can_read(tmp_path: Path):
    # `secfoo run --changed-files` takes a FILE of newline-separated paths; a
    # comma-joined string makes every scoped hook fail with ChangedScopeError.
    from secfoo.automations.engine import _build_detached_run_argv
    from secfoo.targets.diff import load_changed_files

    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    recipe = load_recipes()["secret-on-edit"]

    argv = _build_detached_run_argv(
        recipe,
        str(project),
        [str(project / "src" / "app.py"), "README.md"],
        "claude",
        work_dir=work_dir,
    )

    value = Path(argv[argv.index("--changed-files") + 1])
    assert value.parent == work_dir and value.is_file()
    # Absolute host paths become relative to the scan target, matching finding paths.
    assert load_changed_files(value) == ["src/app.py", "README.md"]


def test_hook_writes_a_block_reason_to_stderr_on_exit_2(monkeypatch: pytest.MonkeyPatch):
    # Claude-style hosts (Claude Code, Devin, Droid, Kiro) read the reason for an
    # exit-2 block from stderr; on stdout the agent is blocked without knowing why.
    monkeypatch.setattr(
        "secfoo.automations.engine.execute_hook",
        lambda *a, **k: ("secfoo: blocked, secret found in config.py", 2, None),
    )
    res = CliRunner().invoke(app, ["hook", "commit-guard", "--host", "droid"], input="{}")
    assert res.exit_code == 2
    assert "secret found" in res.stderr
    assert "secret found" not in res.stdout


@pytest.mark.parametrize(
    ("host", "fixture_rel"),
    [
        ("antigravity", "antigravity/pre_tool_use.json"),
        ("claude", "claude/v1/pre_shell.json"),
        ("cline", "cline/pre_tool_use.json"),
        ("codex", "codex/pre_tool_use.json"),
        ("copilot", "copilot/pre_tool_use.json"),
        ("cursor", "cursor/v1/pre_shell.json"),
        ("devin", "devin/pre_tool_use.json"),
        ("droid", "droid/pre_tool_use.json"),
        ("gemini", "gemini/before_tool.json"),
        ("grok-build", "grok_build/before_shell.json"),
        ("kiro", "kiro/pre_tool_use.json"),
        ("opencode", "opencode/execute_before.json"),
    ],
)
def test_declared_host_is_authoritative_with_empty_env(
    host: str,
    fixture_rel: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    raw = (FIXTURES / fixture_rel).read_text(encoding="utf-8")
    parsed_hosts: list[str] = []
    parsed_events: list[str] = []
    orig_parse = parse_for_host

    def spy_parse(effective_host: str, payload, env):
        parsed_hosts.append(effective_host)
        event = orig_parse(effective_host, payload, env)
        parsed_events.append(event.event)
        return event

    monkeypatch.setattr("secfoo.automations.engine.parse_for_host", spy_parse)

    def fake_delegate(_recipe, _event, _files) -> DelegateOutcome:
        return DelegateOutcome(passed=False, findings_count=1, summary="secret found")

    _, code, warn = execute_hook(
        "commit-guard",
        declared_host=host,
        stdin_text=raw,
        env={},
        user_recipes_dir=tmp_path / "none",
        dedup_dir=tmp_path / host,
        delegate_fn=fake_delegate,
    )

    assert warn is None
    assert parsed_hosts == [host]
    assert parsed_events == ["pre_shell"]
    if host == "kiro":
        assert code == 2


def test_detect_host_autodetects_when_declared_host_omitted(caplog: pytest.LogCaptureFixture):
    from secfoo.automations.hosts.base import detect_host

    assert detect_host(None, {}, {"CURSOR_VERSION": "1.2.3"}) == ("cursor", None)
    assert detect_host(None, {"hook_event_name": "PreToolUse"}, {}) == ("claude", None)

    with caplog.at_level("DEBUG", logger="secfoo.automations.hosts.base"):
        host, warn = detect_host("kiro", {"hook_event_name": "preToolUse"}, {})
    assert host == "kiro"
    assert warn is None
    assert any("keeping declared host" in rec.message for rec in caplog.records)


def test_dedup_lock_resolves_store_dir_at_call_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    store = tmp_path / "custom-store"
    monkeypatch.setattr("secfoo.config.STORE_DIR", store)

    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m test"},
            "cwd": str(tmp_path),
            "session_id": "s-store-dir",
        }
    )
    _, code, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        user_recipes_dir=tmp_path / "none",
        delegate_fn=lambda recipe, event, files: DelegateOutcome(passed=True),
    )

    assert code == 0
    locks = list((store / "hook-dedup").glob("*.lock"))
    assert len(locks) == 1


def test_dedup_lock_respects_secfoo_home_env(tmp_path: Path):
    import os
    import subprocess
    import sys

    custom_home = tmp_path / "secfoo-home"
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m test"},
            "cwd": str(tmp_path),
            "session_id": "s-secfoo-home",
        }
    )
    script = (
        "import sys; "
        "from secfoo.automations.engine import DelegateOutcome, execute_hook; "
        "_, code, _ = execute_hook('commit-guard', declared_host='claude', "
        "stdin_text=sys.stdin.read(), env={}, "
        "delegate_fn=lambda r, e, f: DelegateOutcome(passed=True)); "
        "raise SystemExit(code)"
    )
    env = {**os.environ, "SECFOO_HOME": str(custom_home)}
    proc = subprocess.run(
        [sys.executable, "-c", script],
        input=stdin,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    locks = list((custom_home / "hook-dedup").glob("*.lock"))
    assert len(locks) == 1


def test_dedup_replays_cached_deny_within_ttl(tmp_path: Path):
    claude_stdin = (FIXTURES / "claude" / "v1" / "pre_shell.json").read_text(encoding="utf-8")
    calls: list[str] = []

    def failing_scan(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        return DelegateOutcome(passed=False, findings_count=1, summary="AWS key found")

    dedup_dir = tmp_path / "dedup"
    out1, code1, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=failing_scan,
    )
    assert code1 == 0
    assert json.loads(out1)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert len(calls) == 1

    # Retrying the identical command within the TTL replays the cached deny without re-scanning.
    out2, code2, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=failing_scan,
    )
    assert code2 == 0
    assert len(calls) == 1
    parsed2 = json.loads(out2)
    assert parsed2["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "AWS key found" in parsed2["hookSpecificOutput"]["permissionDecisionReason"]


def test_dedup_rescans_when_staged_diff_changes(tmp_path: Path):
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    target = repo / "app.py"
    target.write_text('API_KEY = "AKIA1234567890123456"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)

    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m add"},
            "cwd": str(repo),
            "session_id": "s-diff-change",
        }
    )
    calls: list[str] = []

    def scan_by_content(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        if "AKIA" in target.read_text(encoding="utf-8"):
            return DelegateOutcome(passed=False, findings_count=1, summary="secret in staged diff")
        return DelegateOutcome(passed=True, summary="clean")

    dedup_dir = tmp_path / "dedup"
    out1, _, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=scan_by_content,
    )
    assert json.loads(out1)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert len(calls) == 1

    # Fix the secret in the same file and re-stage: same filename + same command must get a fresh scan.
    target.write_text("API_KEY = os.environ['API_KEY']\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)

    out2, code2, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=scan_by_content,
    )
    assert code2 == 0
    assert len(calls) == 2
    assert out2 == ""


def test_dedup_in_flight_lock_waits_for_result_or_fails_closed_for_blocking_recipes(tmp_path: Path):
    import threading

    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m test"},
            "cwd": str(tmp_path),
            "session_id": "s-inflight",
        }
    )
    dedup_dir = tmp_path / "dedup"
    started = threading.Event()
    release = threading.Event()
    calls: list[str] = []
    results: list[tuple[str, int, str | None]] = []

    def slow_deny(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        started.set()
        release.wait(timeout=5)
        return DelegateOutcome(passed=False, findings_count=1, summary="secret found")

    # Case A: second caller arrives while first is in flight and receives its deny once it finishes.
    t1 = threading.Thread(
        target=lambda: results.append(
            execute_hook(
                "commit-guard",
                declared_host="claude",
                stdin_text=stdin,
                env={},
                dedup_dir=dedup_dir,
                delegate_fn=slow_deny,
            )
        )
    )
    t1.start()
    assert started.wait(timeout=2)

    t2_box: list[tuple[str, int, str | None]] = []
    t2 = threading.Thread(
        target=lambda: t2_box.append(
            execute_hook(
                "commit-guard",
                declared_host="claude",
                stdin_text=stdin,
                env={},
                dedup_dir=dedup_dir,
                delegate_fn=slow_deny,
                dedup_wait_seconds=2.0,
            )
        )
    )
    t2.start()
    time.sleep(0.1)
    release.set()
    t1.join(timeout=2)
    t2.join(timeout=2)

    assert len(calls) == 1
    assert len(t2_box) == 1
    assert json.loads(t2_box[0][0])["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Case B: blocking recipe still in flight past wait budget fails closed with deny.
    dedup_blocked = tmp_path / "dedup-blocked"
    started2 = threading.Event()
    release2 = threading.Event()

    def stuck_scan(_recipe, _event, _files) -> DelegateOutcome:
        started2.set()
        release2.wait(timeout=5)
        return DelegateOutcome(passed=True)

    t3 = threading.Thread(
        target=lambda: execute_hook(
            "commit-guard",
            declared_host="claude",
            stdin_text=stdin,
            env={},
            dedup_dir=dedup_blocked,
            delegate_fn=stuck_scan,
        )
    )
    t3.start()
    assert started2.wait(timeout=2)
    try:
        out_busy, code_busy, _ = execute_hook(
            "commit-guard",
            declared_host="claude",
            stdin_text=stdin,
            env={},
            dedup_dir=dedup_blocked,
            delegate_fn=stuck_scan,
            dedup_wait_seconds=0.05,
        )
        assert code_busy == 0
        parsed_busy = json.loads(out_busy)
        assert parsed_busy["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "already in progress" in parsed_busy["hookSpecificOutput"]["permissionDecisionReason"]

        # Case C: non-blocking recipe in flight past wait budget warns instead of denying.
        user_recipes = tmp_path / "user-recipes"
        user_recipes.mkdir()
        (user_recipes / "advisory-guard.toml").write_text(
            'id = "advisory-guard"\nversion = 1\nevents = ["pre_shell"]\nblocking = false\nskills = ["sast"]\n',
            encoding="utf-8",
        )
        dedup_warn = tmp_path / "dedup-warn"
        started3 = threading.Event()
        release3 = threading.Event()

        def stuck_advisory(_recipe, _event, _files) -> DelegateOutcome:
            started3.set()
            release3.wait(timeout=5)
            return DelegateOutcome(passed=True)

        t4 = threading.Thread(
            target=lambda: execute_hook(
                "advisory-guard",
                declared_host="claude",
                stdin_text=stdin,
                env={},
                user_recipes_dir=user_recipes,
                dedup_dir=dedup_warn,
                delegate_fn=stuck_advisory,
            )
        )
        t4.start()
        assert started3.wait(timeout=2)
        try:
            out_adv, code_adv, _ = execute_hook(
                "advisory-guard",
                declared_host="claude",
                stdin_text=stdin,
                env={},
                user_recipes_dir=user_recipes,
                dedup_dir=dedup_warn,
                delegate_fn=stuck_advisory,
                dedup_wait_seconds=0.05,
            )
            assert code_adv == 0
            assert "already in progress" in json.loads(out_adv)["systemMessage"]
        finally:
            release3.set()
            t4.join(timeout=2)
    finally:
        release2.set()
        t3.join(timeout=2)


def test_dedup_expired_lock_triggers_fresh_scan(tmp_path: Path):
    import os

    claude_stdin = (FIXTURES / "claude" / "v1" / "pre_shell.json").read_text(encoding="utf-8")
    calls: list[str] = []

    def scan(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        return DelegateOutcome(passed=False, findings_count=1, summary="secret found")

    dedup_dir = tmp_path / "dedup"
    execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=scan,
    )
    assert len(calls) == 1

    # Age the lock past the TTL so the next invocation runs a fresh scan.
    locks = list(dedup_dir.glob("*.lock"))
    assert len(locks) == 1
    expired = time.time() - 60.0
    os.utime(locks[0], (expired, expired))

    out2, _, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=claude_stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=scan,
    )
    assert len(calls) == 2
    assert json.loads(out2)["hookSpecificOutput"]["permissionDecision"] == "deny"
