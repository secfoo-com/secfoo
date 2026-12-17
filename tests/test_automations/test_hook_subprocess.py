"""The hook engine's real scan path: `python -m secfoo run` in a subprocess (#341).

The other automations tests inject `delegate_fn`, which bypasses the
subprocess entirely. That is how a missing `secfoo/__main__.py` shipped:
every real scan exited 1, the engine reported "scan did not complete", and
commit-guard warned instead of denying. These tests run the real path with
the deterministic fake agent.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from secfoo.__about__ import __version__
from secfoo.automations.engine import _build_detached_run_argv, execute_hook
from secfoo.automations.recipes import get_recipe

CI_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ci"


def test_python_dash_m_secfoo_runs_the_cli() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "secfoo", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert __version__ in proc.stdout


def test_scan_argv_reruns_this_interpreter_or_the_frozen_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipe = get_recipe("commit-guard")
    assert recipe is not None

    argv = _build_detached_run_argv(recipe, str(tmp_path), [], "fake", work_dir=tmp_path)
    assert argv[:4] == [sys.executable, "-m", "secfoo", "run"]

    # A PyInstaller build (npm package, standalone binary) is the CLI itself.
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    argv = _build_detached_run_argv(recipe, str(tmp_path), [], "fake", work_dir=tmp_path)
    assert argv[:2] == [sys.executable, "run"]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, timeout=30)


@pytest.fixture
def staged_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    # The scan subprocess inherits os.environ: keep its store and agent hermetic.
    monkeypatch.setenv("SECFOO_HOME", str(tmp_path / "secfoo-home"))
    monkeypatch.setenv("SECFOO_FAKE_AGENT", "1")
    monkeypatch.delenv("SECFOO_HOOK_ACTIVE", raising=False)
    return repo


def _commit_payload(repo: Path) -> str:
    return json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "subprocess-test",
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m wip"},
        }
    )


def test_commit_guard_denies_through_the_real_scan_subprocess(
    staged_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECFOO_FAKE_REPORT_FILE", str(CI_FIXTURES / "canned_report_high.md"))

    out, code, warning = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=_commit_payload(staged_repo),
        env={},
        dedup_dir=tmp_path / "dedup",
        agent_override="fake",
    )

    assert warning is None
    assert code == 0
    decision = json.loads(out)["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny", out
    assert "high" in decision["permissionDecisionReason"].lower()


def test_commit_guard_allows_a_clean_scan_through_the_real_subprocess(
    staged_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECFOO_FAKE_REPORT_FILE", str(CI_FIXTURES / "canned_report_clean.md"))

    out, code, warning = execute_hook(
        "commit-guard",
        declared_host="claude",
        stdin_text=_commit_payload(staged_repo),
        env={},
        dedup_dir=tmp_path / "dedup",
        agent_override="fake",
    )

    assert warning is None
    assert code == 0
    # Allow renders as empty output for Claude Code; never a "did not complete" warning.
    assert "did not complete" not in out
    assert out == ""
