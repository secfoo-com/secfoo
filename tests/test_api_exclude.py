"""SECFOO-81: the api agent must honour --exclude.

The api agent pastes the target's files into the model prompt itself, so the
"## Scope" instructions every agent gets in its prompt are not enough: an
excluded file (a .env, a vendored repo) was still sent to the model provider.
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

from secfoo.agents.api import (
    ApiAdapter,
    _is_excluded,
    _normalize_excludes,
    collect_files,
)
from secfoo.runner import execute_runs
from secfoo.storage.repository import RunRepository

REPORT = "# SAST Report\n\n## Summary\nok\n**Overall risk rating:** Low.\n"


def _git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        check=True, capture_output=True, text=True,
    )


@pytest.fixture
def target(tmp_path):
    root = tmp_path / "target"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("print('main')\n")
    (root / "app" / "views.py").write_text("print('views')\n")
    (root / ".env").write_text("API_TOKEN=do-not-send\n")
    (root / "third_party" / "lib").mkdir(parents=True)
    (root / "third_party" / "lib" / "vendored.py").write_text("print('vendored')\n")
    (root / "certs").mkdir()
    (root / "certs" / "server.pem").write_text("placeholder certificate, not a key\n")
    return root


@pytest.fixture
def model(monkeypatch, tmp_path):
    """Fake LiteLLM that records every prompt it is sent."""
    module = types.SimpleNamespace(prompts=[])

    def _completion(**kwargs):
        module.prompts.append(kwargs["messages"][-1]["content"])
        return types.SimpleNamespace(
            choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=REPORT))],
            usage=types.SimpleNamespace(prompt_tokens=10, completion_tokens=10),
        )

    module.completion = _completion
    module.completion_cost = lambda completion_response: 0.0
    monkeypatch.setitem(sys.modules, "litellm", module)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr("secfoo.runner.run_dir", lambda run_uuid: tmp_path / "reports" / run_uuid)
    monkeypatch.setattr("secfoo.runner.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.runner.get_adapter", lambda agent_id: ApiAdapter())
    return module


def _sent_files(prompt: str) -> set[str]:
    """Paths of the files in the prompt (labels are JSON-encoded: `===== FILE: "app/main.py" =====`)."""
    return {
        json.loads(line[len("===== FILE: "):-len(" =====")])
        for line in prompt.splitlines()
        if line.startswith("===== FILE: ")
    }


# -- collect_files -------------------------------------------------------------


def test_collect_files_leaves_out_excluded_files_and_directories(target):
    text = collect_files(target, exclude_paths=["app/views.py", "third_party/", ".env"])

    assert _sent_files(text) == {"app/main.py", "certs/server.pem"}
    assert "do-not-send" not in text


def test_collect_files_without_excludes_is_unchanged(target):
    assert _sent_files(collect_files(target)) == {
        ".env", "app/main.py", "app/views.py", "certs/server.pem", "third_party/lib/vendored.py",
    }


@pytest.mark.parametrize(
    "pattern",
    ["third_party", "third_party/", "./third_party", "third_party/lib", "third_party\\lib", "lib", "*.py"],
)
def test_the_ways_people_write_a_directory_exclusion_all_work(target, pattern):
    assert "third_party/lib/vendored.py" not in _sent_files(collect_files(target, exclude_paths=[pattern]))


def test_a_glob_without_a_slash_matches_at_any_depth(target):
    sent = _sent_files(collect_files(target, exclude_paths=["*.pem"]))
    assert "certs/server.pem" not in sent
    assert "app/main.py" in sent


def test_an_absolute_path_inside_the_target_is_excluded(target):
    sent = _sent_files(collect_files(target, exclude_paths=[str(target / "app" / "views.py")]))
    assert "app/views.py" not in sent
    assert "app/main.py" in sent


def test_a_path_outside_the_target_or_blank_excludes_nothing(target, tmp_path):
    everything = _sent_files(collect_files(target))
    assert _sent_files(collect_files(target, exclude_paths=[str(tmp_path / "elsewhere"), "  ", ".", "./"])) == everything


def test_a_rooted_pattern_does_not_match_a_similarly_named_path():
    patterns = _normalize_excludes(["app/view"], Path("/x"))
    assert not _is_excluded("app/views.py", patterns)  # a prefix of the name, not the path
    assert _is_excluded("app/view/index.py", patterns)


# -- end to end through the runner ---------------------------------------------


def test_exclude_reaches_the_api_agent_through_execute_runs(tmp_path, target, model):
    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    try:
        execute_runs(
            skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="api", repo=repo,
            exclude_paths=["app/views.py", ".env"],
        )
    finally:
        repo.close()

    sent = _sent_files(model.prompts[-1])
    assert "app/views.py" not in sent
    assert ".env" not in sent
    assert "do-not-send" not in model.prompts[-1]
    assert "app/main.py" in sent


def test_an_incremental_scan_does_not_send_an_excluded_changed_file(tmp_path, target, model):
    """Memory Bank: an incremental scan reads only changed files -- but an
    excluded file that changed must still not be sent."""
    _git(target, "init", "-q")
    _git(target, "add", "-A")
    _git(target, "commit", "-q", "-m", "initial")
    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    try:
        scan = {
            "skill_ids": ["sast"], "target": str(target), "confluence_urls": [], "agent_id": "api", "repo": repo,
            "exclude_paths": ["app/views.py"],
        }
        execute_runs(**scan)
        (target / "app" / "views.py").write_text("print('views v2')\n")
        (target / "app" / "main.py").write_text("print('main v2')\n")
        _git(target, "commit", "-q", "-am", "edit both")
        execute_runs(**scan)
        last_run = repo.list_runs()[0]
    finally:
        repo.close()

    assert _sent_files(model.prompts[-1]) == {"app/main.py"}
    assert last_run.scan_scope == ["app/main.py"]
