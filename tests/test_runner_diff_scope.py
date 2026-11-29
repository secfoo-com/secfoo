"""#109 runner behaviour: a diff-scoped run must not close findings it never
looked at, and must tag findings in unchanged files as context."""

from __future__ import annotations

import subprocess
from pathlib import Path

from secfoo.agents.base import AgentAdapter, AgentResult
from secfoo.baseline import Baseline, BaselineEntry
from secfoo.runner import execute_runs
from secfoo.storage.repository import RunRepository
from test_runner import _patch_runner

_VECTOR = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"


def _report(*rows: tuple[str, str, str, str]) -> str:
    lines = [
        "# SAST Report", "", "## 3. Findings Register",
        "| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |",
        "|----|---------|----------|-----|-------|-------------|----------|---------|",
    ]
    for finding_id, title, cwe, path in rows:
        lines.append(f"| {finding_id} | {title} | High | {cwe} | A03:2021 | {_VECTOR} | `{path}` | Confirmed |")
    return "\n".join(lines) + "\n"


_BOTH = _report(
    ("F1", "SQL Injection in db", "CWE-89", "app/db.py:42"),
    ("F2", "XSS in view", "CWE-79", "app/views.py:8"),
)
_ONLY_DB = _report(("F1", "SQL Injection in db", "CWE-89", "app/db.py:42"))


class _SequenceAdapter(AgentAdapter):
    name = "fake"
    binary = "fake-binary"
    default_timeout_seconds = 30

    def __init__(self, reports: list[str]) -> None:
        self.reports = reports

    def build_command(self, prompt, *, workdir):
        return ["fake-binary"]

    def is_available(self) -> bool:
        return True

    def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
        return AgentResult(
            agent=self.name, exit_code=0, stdout="ok", stderr="", duration_seconds=0.1,
            timed_out=False, status="success", raw_report=self.reports.pop(0),
        )


def _git_repo(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "app").mkdir(parents=True)
    (target / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    (target / "app" / "views.py").write_text("y = 1\n", encoding="utf-8")
    for args in (
        ("init", "-q"), ("config", "user.email", "t@example.com"), ("config", "user.name", "T"),
        ("add", "."), ("commit", "-qm", "base"),
    ):
        subprocess.run(["git", "-C", str(target), *args], check=True, capture_output=True, text=True)
    return target


def test_diff_run_tags_context_findings_and_keeps_out_of_scope_findings_open(tmp_path, monkeypatch):
    _patch_runner(monkeypatch, tmp_path)
    target = _git_repo(tmp_path)
    adapter = _SequenceAdapter([_BOTH, _BOTH, _ONLY_DB])
    monkeypatch.setattr("secfoo.runner.get_adapter", lambda agent_id: adapter)

    repo = RunRepository(db_path=tmp_path / "db.sqlite")

    def scan(changed_files: str | None = None):
        return execute_runs(
            skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude",
            repo=repo, changed_files=changed_files,
        )[0]

    scan()  # a full audit: both findings open
    diff = scan("app/db.py")
    assert {f.scope for f in diff.gate_findings} == {"changed", "context"}

    rows = {
        row["fingerprint"]: row
        for _skill, row in repo.list_structured_findings(skill_ids=["sast"], status=None)
    }
    assert {row["scope"] for row in rows.values()} == {"changed", "context"}
    assert all(row["status"] == "open" for row in rows.values())

    # A third run that didn't look at app/views.py must not close its finding.
    third = scan("app/db.py")
    assert third.gate_findings and third.gate_findings[0].scope == "changed"
    rows = {
        row["fingerprint"]: row
        for _skill, row in repo.list_structured_findings(skill_ids=["sast"], status=None)
    }
    assert len(rows) == 2
    assert all(row["status"] == "open" for row in rows.values())
    repo.close()


def test_baseline_run_marks_accepted_findings_for_the_dashboard(tmp_path, monkeypatch):
    _patch_runner(monkeypatch, tmp_path)
    target = _git_repo(tmp_path)
    adapter = _SequenceAdapter([_BOTH])
    monkeypatch.setattr("secfoo.runner.get_adapter", lambda agent_id: adapter)

    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    execute_runs(
        skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude", repo=repo,
    )
    fingerprints = [row.fingerprint for row in repo.list_sast_findings()]
    assert len(fingerprints) == 2

    baseline = Baseline(entries={
        fingerprints[0]: BaselineEntry(fingerprints[0], "sast", "high", "SQLi", reason="issue 42"),
    })
    adapter.reports = [_BOTH]
    execute_runs(
        skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude", repo=repo,
        baseline=baseline,
    )
    marked = {row.fingerprint: row.baseline_accepted for row in repo.list_sast_findings()}
    assert "issue 42" in marked[fingerprints[0]]
    assert marked[fingerprints[1]] is None
    repo.close()


def test_diff_run_prompt_names_changed_files(tmp_path, monkeypatch):
    _patch_runner(monkeypatch, tmp_path)
    target = _git_repo(tmp_path)
    captured = {}

    # Use a real adapter that records the rendered prompt.
    class PromptAdapter(_SequenceAdapter):
        def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
            captured["prompt"] = prompt
            return super().run(prompt, workdir=workdir, timeout=timeout, prev_commit=prev_commit)

    monkeypatch.setattr("secfoo.runner.get_adapter", lambda agent_id: PromptAdapter([_ONLY_DB]))
    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    execute_runs(
        skill_ids=["sast"], target=str(target), confluence_urls=[], agent_id="claude",
        repo=repo, changed_files="app/db.py",
    )
    repo.close()
    assert "app/db.py" in captured["prompt"]
    assert "Scope: context" in captured["prompt"]
