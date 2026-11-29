"""#109: changed-path computation, prompt brief, and scope tagging."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from secfoo.diff_scope import (
    DiffScopeError,
    changed_files_from_text,
    changed_paths_since,
    normalize_paths,
    path_in_scope,
    scope_markers,
    validate_diff_scope,
)
from secfoo.skills.renderer import TargetContext, render_prompt


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    (repo / "app").mkdir()
    (repo / "app" / "db.py").write_text("old = 1\n", encoding="utf-8")
    (repo / "app" / "views.py").write_text("view = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def test_changed_paths_since_uses_merge_base_and_committed_changes(git_repo: Path):
    base = subprocess.run(
        ["git", "-C", str(git_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    (git_repo / "app" / "db.py").write_text("old = 2\n", encoding="utf-8")
    _git(git_repo, "add", ".")
    _git(git_repo, "commit", "-qm", "change")
    assert changed_paths_since(git_repo, base) == ["app/db.py"]


def test_changed_paths_since_includes_both_sides_of_a_rename(git_repo: Path):
    base = subprocess.run(
        ["git", "-C", str(git_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    _git(git_repo, "mv", "app/db.py", "app/storage.py")
    _git(git_repo, "commit", "-qm", "rename")
    assert changed_paths_since(git_repo, base) == ["app/db.py", "app/storage.py"]


def test_missing_ref_and_non_git_target_fail(git_repo: Path, tmp_path: Path):
    with pytest.raises(DiffScopeError, match="does not exist"):
        changed_paths_since(git_repo, "no-such-ref")
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(DiffScopeError, match="need a git repository"):
        validate_diff_scope(target=str(plain), changed_since="HEAD", changed_files=None)
    with pytest.raises(DiffScopeError, match="need a git repository"):
        validate_diff_scope(target=str(plain), changed_since=None, changed_files="app/db.py")


def test_changed_files_list_and_path_normalization():
    assert changed_files_from_text("# paths\n  app/db.py  \n\n\"app/views.py\"\n") == [
        "app/db.py", "app/views.py",
    ]
    assert normalize_paths(["./App/DB.py", "app/db.py", "", "app\\views.py"]) == [
        "app/db.py", "app/views.py",
    ]
    assert path_in_scope("app/db/query.py", ["app/db"]) == "changed"
    assert path_in_scope("app/views.py", ["app/db"]) == "context"
    assert path_in_scope("app/views.py", None) == "changed"


def test_explicit_scope_marker_in_report_wins():
    report = """# SAST Report

## 3. Detailed Findings

### [High] F1: Injection in db
Scope: context
"""
    markers = scope_markers(report)
    assert markers["f1"] == "context"
    assert markers["injection in db"] == "context"


def test_prompt_names_changed_files_and_asks_for_scope_tag(tmp_path: Path):
    from secfoo.skills.loader import load_skill

    target = TargetContext(
        kind="local", local_path=tmp_path, display_source=str(tmp_path),
        changed_paths=("app/db.py",), diff_ref="origin/main",
    )
    prompt = render_prompt(load_skill("sast"), target, depth="quick")
    assert "app/db.py" in prompt
    assert "origin/main" in prompt
    assert "Scope: context" in prompt
    assert "code that calls them" in prompt
