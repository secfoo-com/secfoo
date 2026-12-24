"""Tests for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from secfoo import runner as secfoo_runner
from secfoo.automations import engine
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


def test_cli_enables_and_runs_a_user_recipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    user_recipes = tmp_path / "automations"
    user_recipes.mkdir()
    (user_recipes / "my-guard.toml").write_text(
        'id = "my-guard"\nskills = ["secret-scanning"]\nevents = ["pre_shell"]\nshell_match = "^git commit"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("secfoo.automations.recipes.DEFAULT_USER_RECIPES_DIR", user_recipes)
    payload = json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
    )

    enabled = runner.invoke(app, ["automations", "enable", "my-guard", "--project-dir", str(tmp_path)])
    hook = runner.invoke(app, ["hook", "my-guard"], input=payload)

    assert enabled.exit_code == 0, enabled.output
    assert "secfoo hook my-guard" in (tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert hook.exit_code == 0
    assert "unknown automation recipe" not in hook.output


@pytest.mark.parametrize(
    "text",
    [
        "id = ",
        "version = 1",
        'id = "commit-guard"\nversion = "one"',
        'id = "commit-guard"\nskills = 1',
        'id = "commit-guard"\nbudget_seconds = inf',
        'id = "commit-guard"\nbudget_seconds = -1',
        'id = "commit-guard"\nbudget_seconds = 0',
        'id = "commit-guard"\nbudget_seconds = 1.5',
        'id = "commit-guard"\nbudget_seconds = true',
        'id = "commit-guard"\nblocking = 0',
        'id = "commit-guard"\nshell_match = "("',
        'id = "commit-guard"\nshell_match = 1',
        'id = "commit-guard"\nskills = []',
        'id = "commit-guard"\nskills = "sast"',
        'id = "commit-guard"\nskills = ["secret-scaning"]',
        'id = "commit-guard"\nagent = "claud"',
        'id = "commit-guard"\nscope = "stagd"',
        'id = "commit-guard"\nevents = "pre_shell"',
        'id = "commit-guard"\nevents = ["pre-shell"]',
        'id = "commit-guard"\nfail_on = "medum"',
        pytest.param("id = " + "[" * 5000, id="deep-nesting"),
    ],
)
def test_broken_user_recipe_does_not_disable_the_others(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, text: str
) -> None:
    (tmp_path / "commit-guard.toml").write_text(text, encoding="utf-8")

    recipes = load_recipes(user_dir=tmp_path)

    assert recipes == load_recipes(user_dir=None)
    assert "commit-guard.toml" in caplog.text


def test_user_copy_of_a_builtin_keeps_the_keys_it_leaves_out(tmp_path: Path) -> None:
    path = tmp_path / "commit-guard.toml"
    path.write_text('id = "commit-guard"\nfail_on = "MEDIUM"', encoding="utf-8")
    builtin = load_recipes(user_dir=None)["commit-guard"]

    recipe = load_recipes(user_dir=tmp_path)["commit-guard"]

    assert recipe == replace(builtin, fail_on="medium", source_path=path)


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("git commit -m x", True),
        ("git add -A && git commit -m x", True),
        ("cd sub && git commit -m x", True),
        ("git -C . commit -m x", True),
        ("git --git-dir=/tmp/repo.git -c user.name=a commit -m x", True),
        ("GIT_AUTHOR_NAME=x git commit -m x", True),
        ("cd sub\ngit push origin main", True),
        ('echo "git commit"', False),
        ("git commit-tree HEAD^{tree} -m x", False),
        ("ls -la", False),
    ],
)
def test_commit_guard_matches_chained_and_prefixed_commands(
    tmp_path: Path, command: str, expected: bool
) -> None:
    recipes = load_recipes(user_dir=tmp_path / "empty-user")
    assert recipes["commit-guard"].matches_shell(command) is expected


def test_resolve_shell_cwd_for_cd_and_git_minus_c(tmp_path: Path) -> None:
    recipes = load_recipes(user_dir=tmp_path / "empty-user")
    recipe = recipes["commit-guard"]
    assert Path(recipe.resolve_shell_cwd("cd sub && git commit -m x", str(tmp_path))) == tmp_path / "sub"
    assert Path(recipe.resolve_shell_cwd("git -C nested commit -m x", str(tmp_path))) == tmp_path / "nested"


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

    # 5. Non-blocking budget expiry: returns once the 1s budget is over and spawns detached background scan
    user_recipes = tmp_path / "user-recipes"
    user_recipes.mkdir()
    (user_recipes / "fast-timeout.toml").write_text(
        'id = "fast-timeout"\nversion = 1\nevents = ["pre_shell"]\nbudget_seconds = 1\nskills = ["sast"]\n',
        encoding="utf-8",
    )

    def slow_scan(_recipe: Recipe, _event, _files) -> DelegateOutcome:
        time.sleep(3)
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
    assert elapsed < 2.5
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


def test_cli_automations_scope_enable_disable_status_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from secfoo.automations.manager import doctor_automations, status_automations

    fake_home = tmp_path / "home"
    proj = tmp_path / "proj"
    fake_home.mkdir()
    proj.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    # local scope works for claude
    res_local = CliRunner().invoke(
        app,
        ["automations", "enable", "commit-guard", "--host", "claude", "--project-dir", str(proj), "--scope", "local"],
    )
    assert res_local.exit_code == 0, res_local.stdout
    assert (proj / ".claude" / "settings.local.json").is_file()

    # local scope rejected for hosts without a local config file
    res_bad = CliRunner().invoke(
        app,
        ["automations", "enable", "commit-guard", "--host", "codex", "--project-dir", str(proj), "--scope", "local"],
    )
    assert res_bad.exit_code == 1
    assert "local" in res_bad.stderr.lower()

    # user scope enable + status + disable
    res_user = CliRunner().invoke(
        app,
        ["automations", "enable", "commit-guard", "--host", "claude", "--project-dir", str(proj), "--scope", "user"],
    )
    assert res_user.exit_code == 0, res_user.stdout
    user_cfg = fake_home / ".claude" / "settings.json"
    assert user_cfg.is_file()
    assert any(Path(entry["path"]) == user_cfg for entry in status_automations(proj, home_dir=fake_home))

    # doctor reports user-scope codex config issues
    codex_user = fake_home / ".codex" / "hooks.json"
    codex_user.parent.mkdir(parents=True)
    codex_user.write_text("{bad json", encoding="utf-8")
    issues = doctor_automations(proj, tool="codex", home_dir=fake_home)
    assert any("invalid JSON" in issue for issue in issues)

    res_dis = CliRunner().invoke(
        app,
        ["automations", "disable", "commit-guard", "--host", "claude", "--project-dir", str(proj), "--scope", "user"],
    )
    assert res_dis.exit_code == 0, res_dis.stdout
    assert not any(Path(entry["path"]) == user_cfg for entry in status_automations(proj, home_dir=fake_home))


def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run in tmp_path with an empty home: status also reads user-scope hook configs."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(tmp_path)


def _automations(*args: str) -> str:
    result = runner.invoke(app, ["automations", *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_automations_list_keeps_event_brackets():
    output = _automations("list")
    assert "[pre_shell]" in output
    assert "[post_edit]" in output


def test_automations_status_distinguishes_recipes_with_same_event(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    for recipe in ("commit-guard", "pr-security-review"):
        _automations("enable", recipe, "--host", "claude")
    rows = _automations("status").splitlines()
    assert len(rows) == 2
    for recipe in ("commit-guard", "pr-security-review"):
        assert any(f"claude  {recipe}  PreToolUse" in row and "settings.json" in row for row in rows)


def test_automations_status_distinguishes_hosts_sharing_cursor_config(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    _automations("enable", "commit-guard", "--host", "grok-build")
    _automations("enable", "secret-on-edit", "--host", "cursor")
    rows = _automations("status").splitlines()
    assert len(rows) == 2
    assert any(row.startswith("grok-build  commit-guard  beforeShellExecution") for row in rows)
    assert any(row.startswith("cursor  secret-on-edit  afterFileEdit") for row in rows)


def test_automations_opencode_reenable_is_unchanged(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    args = ("enable", "commit-guard", "--host", "opencode")
    assert _automations(*args).startswith("enabled:")
    assert _automations(*args).startswith("unchanged:")


def test_automations_status_lists_each_opencode_recipe(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    _automations("enable", "commit-guard", "--host", "opencode")
    _automations("enable", "secret-on-edit", "--host", "opencode")
    output = _automations("status")
    assert "opencode  commit-guard  pre_shell" in output
    assert "opencode  secret-on-edit  post_edit" in output


@pytest.mark.parametrize("host", ["copilot", "kiro", "cline"])
def test_automations_status_names_recipe_for_other_hook_formats(host, tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    _automations("enable", "commit-guard", "--host", host)
    assert _automations("status").startswith(f"{host}  commit-guard  ")


def test_automations_status_ignores_malformed_opencode_map(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    plugin = tmp_path / ".opencode" / "plugins" / "secfoo.ts"
    plugin.parent.mkdir(parents=True)
    plugin.write_text("const RECIPE_MAP", encoding="utf-8")
    assert "No secfoo automations enabled" in _automations("status")


def _init_temp_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for cmd in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.name", "Test User"],
        ["git", "config", "user.email", "test@example.com"],
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
    (repo / "tracked.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "tracked.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)


def test_commit_guard_scans_commit_all_unstaged_changes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)
    (repo / "tracked.py").write_text("x = 2\n", encoding="utf-8")

    seen: list[list[str]] = []
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -am 'update'"},
            "cwd": str(repo),
        }
    )
    _, code, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=tmp_path / "dedup",
        delegate_fn=lambda _r, _e, files: (seen.append(list(files)), DelegateOutcome(passed=True))[1],
    )
    assert code == 0
    assert seen == [["tracked.py"]]


def test_commit_guard_scans_explicit_commit_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)
    (repo / "tracked.py").write_text("x = 2\n", encoding="utf-8")

    seen: list[list[str]] = []
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit tracked.py -m 'direct'"},
            "cwd": str(repo),
        }
    )
    _, code, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=tmp_path / "dedup",
        delegate_fn=lambda _r, _e, files: (seen.append(list(files)), DelegateOutcome(passed=True))[1],
    )
    assert code == 0
    assert seen == [["tracked.py"]]


def test_commit_guard_scans_push_ahead_of_upstream(tmp_path: Path) -> None:
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)
    subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=repo, check=True, capture_output=True)

    (repo / "pushed.py").write_text("y = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "pushed.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "ahead"], cwd=repo, check=True, capture_output=True)

    seen: list[list[str]] = []
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git push"},
            "cwd": str(repo),
        }
    )
    _, code, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=tmp_path / "dedup",
        delegate_fn=lambda _r, _e, files: (seen.append(list(files)), DelegateOutcome(passed=True))[1],
    )
    assert code == 0
    assert seen == [["pushed.py"]]


def _fake_git_lines(_cwd: str, args: list[str]) -> list[str] | None:
    if args[:3] == ["diff", "--cached", "--name-only"]:
        return ["<staged>"]
    if args[:4] == ["diff", "--name-only", "-z", "HEAD"]:
        return ["<tracked>"]
    if args[:3] == ["diff", "--name-only", "-z"]:
        return ["<pushed>"]
    return None


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # A message attached to -m that contains "a" is not -a.
        ("git commit -m'fix a bug'", ["<staged>"]),
        ('git commit -m "fix a bug"', ["<staged>"]),
        ('git commit -am "msg"', ["<tracked>"]),
        ("git commit -vam x", ["<tracked>"]),
        ("git commit --all -m x", ["<tracked>"]),
        # -u and -S take a value only when attached, so the next token is a path.
        ("git commit -u app.py -m x", ["app.py"]),
        ("git commit -S app.py -m x", ["app.py"]),
        ("git commit --untracked-files app.py -m x", ["app.py"]),
        ("git commit -F msg.txt app.py", ["app.py"]),
        ("git commit -Fmsg.txt app.py", ["app.py"]),
        ("git commit --message x app.py", ["app.py"]),
        ("git commit --message=x app.py", ["app.py"]),
        ("git commit -m x -- app.py", ["app.py"]),
        ("git commit -i app.py -m x", ["<staged>", "app.py"]),
        # Other segments of a chained command are not commit paths.
        ('git commit -m "x"; echo done', ["<staged>"]),
        ('git commit -m "x" && git push', ["<staged>", "<pushed>"]),
        ("git add . && git commit -m x", ["<staged>"]),
        ("GIT_AUTHOR_NAME=a git -C sub commit app.py -m x", ["app.py"]),
        ("gh pr create --fill", ["<staged>"]),
    ],
)
def test_staged_scope_reads_commit_and_push_arguments(command: str, expected: list[str]) -> None:
    with patch.object(engine, "_run_git_lines", side_effect=_fake_git_lines):
        assert engine._files_for_staged_scope(".", command) == expected


@pytest.fixture
def monorepo(tmp_path: Path) -> Path:
    """A repo with one pushed commit, one unpushed commit and staged changes."""

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            cwd=repo, check=True, capture_output=True,
        )

    repo = tmp_path / "repo"
    (repo / "backend").mkdir(parents=True)
    (repo / "web").mkdir()
    git("init", "-b", "main")
    (repo / "README").write_text("x", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "pushed")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    (repo / "backend" / "api.py").write_text("x = 1", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "unpushed")
    (repo / "backend" / "app.py").write_text("x = 1", encoding="utf-8")
    (repo / "web" / "x.js").write_text("x = 1", encoding="utf-8")
    git("add", ".")
    return repo


@pytest.mark.parametrize(
    ("recipe", "folder", "command", "expected"),
    [
        ("commit-guard", "", "git commit -m x", ["backend/app.py", "web/x.js"]),
        ("commit-guard", "backend", "git commit -m x", ["backend/app.py", "web/x.js"]),
        ("commit-guard", "", "cd backend && git commit -m x", ["backend/app.py", "web/x.js"]),
        ("commit-guard", "backend", "git commit -am x", ["backend/app.py", "web/x.js"]),
        ("commit-guard", "backend", "git commit app.py -m x", ["backend/app.py"]),
        ("commit-guard", "backend", "git commit ../web/x.js -m x", ["web/x.js"]),
        ("pr-security-review", "backend", "git push", ["backend/api.py"]),
    ],
)
def test_a_hook_in_a_subdirectory_scans_the_files_git_reports(
    monorepo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    recipe: str, folder: str, command: str, expected: list[str],
) -> None:
    # git lists changed files from the repository root, not from the current
    # folder, so the scan has to start there to find them.
    scans: list[tuple[Path, list[str]]] = []

    def fake_scan(_recipe, cwd, changed_files, **_kwargs):
        scans.append((Path(cwd), changed_files))
        return DelegateOutcome(passed=True), False

    monkeypatch.setattr(engine, "_run_subprocess_with_budget", fake_scan)
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(monorepo / folder),
            "session_id": "s-subdirectory",
        }
    )
    _, _, warning = execute_hook(
        recipe, declared_host="claude", stdin_text=stdin, env={},
        user_recipes_dir=tmp_path / "none", dedup_dir=tmp_path / "dedup",
    )

    assert warning is None
    [(target, changed)] = scans
    assert target.resolve() == monorepo.resolve()
    assert sorted(changed) == expected
    assert all((target / name).is_file() for name in changed)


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


def test_dedup_rescans_commit_all_when_an_unstaged_tracked_file_changes(tmp_path: Path) -> None:
    """`git commit -a` scans unstaged tracked files (#344), which the staged diff does not
    cover. Editing one between two identical commands must get a fresh scan, not a replay."""
    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)
    target = repo / "tracked.py"
    target.write_text("x = 2\n", encoding="utf-8")
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -am 'update'"},
            "cwd": str(repo),
            "session_id": "s-commit-all",
        }
    )
    calls: list[str] = []

    def scan_by_content(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        if "LEAKED_TOKEN" in target.read_text(encoding="utf-8"):
            return DelegateOutcome(passed=False, findings_count=1, summary="secret in tracked file")
        return DelegateOutcome(passed=True, summary="clean")

    dedup_dir = tmp_path / "dedup"
    kwargs = {"declared_host": "claude", "stdin_text": stdin, "env": {}, "dedup_dir": dedup_dir}
    out1, _, _ = execute_hook("commit-guard", delegate_fn=scan_by_content, **kwargs)
    assert out1 == ""
    assert len(calls) == 1

    target.write_text('x = 2\nTOKEN = "LEAKED_TOKEN"\n', encoding="utf-8")
    out2, _, _ = execute_hook("commit-guard", delegate_fn=scan_by_content, **kwargs)
    assert len(calls) == 2
    assert json.loads(out2)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_pr_security_review_scans_outgoing_files_on_pre_shell(tmp_path, monkeypatch):
    import json as _json
    import subprocess as _subprocess
    from pathlib import Path as _Path

    from secfoo.automations.engine import DelegateOutcome, execute_hook

    repo = tmp_path / "repo"
    repo.mkdir()
    _subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    _subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    _subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    _subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    _subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    _subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    _subprocess.run(["git", "commit", "-m", "change"], cwd=repo, check=True, capture_output=True)

    seen_files = []

    def fake_delegate(recipe, event, changed_files):
        seen_files.extend(changed_files)
        return DelegateOutcome(passed=False, findings_count=1, summary="1 high issue found")

    raw = _json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git push"},
            "cwd": str(repo),
            "session_id": "s1",
        }
    )
    out, code, _ = execute_hook(
        "pr-security-review",
        declared_host="claude",
        stdin_text=raw,
        delegate_fn=fake_delegate,
        dedup_dir=tmp_path / "dedup",
    )
    assert seen_files == ["app.py"]
    assert code == 0
    assert _json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    claude_hooks = _json.loads(_Path("plugins/secfoo/hooks/hooks.json").read_text(encoding="utf-8"))
    assert "Stop" not in claude_hooks["hooks"]
    pre_cmds = [h["command"] for h in claude_hooks["hooks"]["PreToolUse"][0]["hooks"]]
    assert "secfoo hook pr-security-review --host claude" in pre_cmds

    cursor_hooks = _json.loads(_Path("plugins/cursor-secfoo/hooks/hooks.json").read_text(encoding="utf-8"))
    assert "stop" not in cursor_hooks["hooks"]
    before_cmds = [h["command"] for h in cursor_hooks["hooks"]["beforeShellExecution"]]
    assert "secfoo hook pr-security-review --host grok-build" in before_cmds


def test_dedup_in_flight_lock_survives_past_replay_ttl(tmp_path: Path):
    import threading

    user_recipes = tmp_path / "user-recipes"
    user_recipes.mkdir()
    (user_recipes / "slow-guard.toml").write_text(
        'id = "slow-guard"\nversion = 1\nevents = ["pre_shell"]\n'
        'budget_seconds = 5\nblocking = true\nskills = ["sast"]\n',
        encoding="utf-8",
    )
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m slow"},
            "cwd": str(tmp_path),
            "session_id": "s-slow-inflight",
        }
    )
    dedup_dir = tmp_path / "dedup"
    started = threading.Event()
    calls: list[str] = []
    first_box: list[tuple[str, int, str | None]] = []

    def slow_deny(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        started.set()
        time.sleep(0.25)
        return DelegateOutcome(passed=False, findings_count=1, summary="slow secret")

    t1 = threading.Thread(
        target=lambda: first_box.append(
            execute_hook(
                "slow-guard",
                declared_host="claude",
                stdin_text=stdin,
                env={},
                user_recipes_dir=user_recipes,
                dedup_dir=dedup_dir,
                delegate_fn=slow_deny,
                dedup_ttl_seconds=0.1,
            )
        )
    )
    t1.start()
    assert started.wait(timeout=2)

    # Sleep past the short replay TTL while Run A is still well inside its budget window.
    time.sleep(0.15)
    out2, code2, _ = execute_hook(
        "slow-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        user_recipes_dir=user_recipes,
        dedup_dir=dedup_dir,
        delegate_fn=slow_deny,
        dedup_ttl_seconds=0.1,
    )
    t1.join(timeout=2)

    assert code2 == 0
    assert len(calls) == 1
    assert json.loads(out2)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "slow secret" in json.loads(out2)["hookSpecificOutput"]["permissionDecisionReason"]
    locks = list(dedup_dir.glob("*.lock"))
    assert len(locks) == 1
    lock_meta = json.loads(locks[0].read_text(encoding="utf-8"))
    assert lock_meta["state"] == "completed"

    # Once the replay TTL elapses after completion, the next invocation scans again.
    time.sleep(0.15)
    out3, _, _ = execute_hook(
        "slow-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        user_recipes_dir=user_recipes,
        dedup_dir=dedup_dir,
        delegate_fn=slow_deny,
        dedup_ttl_seconds=0.1,
    )
    assert len(calls) == 2
    assert json.loads(out3)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_dedup_expired_in_flight_lock_is_reclaimed(tmp_path: Path):
    from secfoo.automations.engine import _acquire_dedup_slot, _compute_diff_hash

    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m retry"},
            "cwd": str(tmp_path),
            "session_id": "s-expired-inflight",
        }
    )
    dedup_dir = tmp_path / "dedup"
    diff_hash = _compute_diff_hash(str(tmp_path), [], "git commit -m retry", scope="staged")
    slot = _acquire_dedup_slot(
        dedup_dir,
        recipe_id="commit-guard",
        session_ref="s-expired-inflight",
        diff_hash=diff_hash,
        ttl_seconds=30.0,
        in_flight_ttl_seconds=135.0,
    )
    assert slot.acquired is True
    slot.lock_file.write_text(
        json.dumps(
            {
                "token": slot.token,
                "started_at": time.time() - 200.0,
                "expires_at": time.time() - 1.0,
                "state": "in_flight",
                "pid": 999999,
            }
        ),
        encoding="utf-8",
    )

    calls: list[str] = []

    def fresh_scan(_recipe, _event, _files) -> DelegateOutcome:
        calls.append("ran")
        return DelegateOutcome(passed=False, findings_count=1, summary="reclaimed scan")

    out, code, _ = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=stdin,
        env={},
        dedup_dir=dedup_dir,
        delegate_fn=fresh_scan,
    )
    assert code == 0
    assert len(calls) == 1
    parsed = json.loads(out)
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "reclaimed scan" in parsed["hookSpecificOutput"]["permissionDecisionReason"]


def test_dedup_late_finish_does_not_clobber_reclaimed_lock(tmp_path: Path):
    from secfoo.automations.engine import (
        _acquire_dedup_slot,
        _read_dedup_result,
        _store_dedup_result,
    )

    dedup_dir = tmp_path / "dedup"
    slot_a = _acquire_dedup_slot(
        dedup_dir,
        recipe_id="commit-guard",
        session_ref="s-race",
        diff_hash="abcd1234",
        ttl_seconds=30.0,
        in_flight_ttl_seconds=135.0,
    )
    assert slot_a.acquired is True

    # Expire run A's lock and reclaim the slot as run B.
    slot_a.lock_file.write_text(
        json.dumps(
            {
                "token": slot_a.token,
                "started_at": time.time() - 200.0,
                "expires_at": time.time() - 1.0,
                "state": "in_flight",
                "pid": 111111,
            }
        ),
        encoding="utf-8",
    )
    slot_b = _acquire_dedup_slot(
        dedup_dir,
        recipe_id="commit-guard",
        session_ref="s-race",
        diff_hash="abcd1234",
        ttl_seconds=30.0,
        in_flight_ttl_seconds=135.0,
    )
    assert slot_b.acquired is True
    assert slot_b.token != slot_a.token
    b_lock_before = slot_b.lock_file.read_text(encoding="utf-8")

    # Run A finishes late; it must leave run B's lock and result slot untouched.
    _store_dedup_result(slot_a, HookResult(decision="deny", event="pre_shell", reason="stale A"))
    assert slot_b.lock_file.read_text(encoding="utf-8") == b_lock_before
    assert not slot_b.result_file.exists()
    assert _read_dedup_result(slot_b) is None
