"""Tests for diff-aware PR scans (--changed-since / --changed-files / --fail-scope)
and findings baselines (--baseline, baseline write/check, SARIF, JSONL, dashboard) (#109).
"""
from __future__ import annotations

import json
import locale
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from jsonschema import Draft7Validator, FormatChecker
from typer.testing import CliRunner

from secfoo.agents.api import _git_changed_files
from secfoo.agents.base import AgentResult
from secfoo.cli import EXIT_GATE_FAILED, app
from secfoo.report.baseline import (
    BaselineError,
    check_baseline,
    load_baseline,
    write_baseline,
)
from secfoo.report.sarif import findings_to_sarif
from secfoo.runner import execute_runs
from secfoo.skills.loader import load_skill
from secfoo.skills.renderer import TargetContext, render_prompt
from secfoo.storage.repository import RunRepository
from secfoo.targets.diff import (
    ChangedScopeError,
    classify_finding_scope,
    load_changed_files,
    resolve_changed_since,
)
from secfoo.web.app import create_app

cli = CliRunner(env={"COLUMNS": "300"})

SARIF_SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())
SARIF_VALIDATOR = Draft7Validator(SARIF_SCHEMA, format_checker=FormatChecker())

_SAST_TWO_FILES = """# Static Application Security Testing Report

## Executive Summary
Findings.

## 3. Findings Register
| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |
|----|---------|----------|-----|-------|-------------|----------|---------|
| F1 | SQLi in alpha | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/a.py:4` | Confirmed |
| F2 | XSS in beta | High | CWE-79 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N | `app/b.py:4` | Confirmed |

## 4. Detailed Findings

### [HIGH] F1: SQLi in alpha
- **Severity:** High | **CWE:** CWE-89 | **OWASP:** A03:2021 | **Location:** `app/a.py:4`
- **CVSS Vector:** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Description:** Raw SQL in a.py.
- **Recommendation:** Parameterize query.

### [HIGH] F2: XSS in beta
- **Severity:** High | **CWE:** CWE-79 | **OWASP:** A03:2021 | **Location:** `app/b.py:4`
- **CVSS Vector:** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`
- **Description:** Reflected output in b.py.
- **Recommendation:** Escape output.
"""

_SAST_CONTEXT_AND_CHANGED = """# Static Application Security Testing Report

## Executive Summary
Diff scan report.

## 3. Findings Register
| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |
|----|---------|----------|-----|-------|-------------|----------|---------|
| F1 | Unchecked helper in context | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/b.py:4` | Confirmed |

## 4. Detailed Findings

### [HIGH] F1: Unchecked helper in context
- **Severity:** High | **CWE:** CWE-89 | **OWASP:** A03:2021 | **Location:** `app/b.py:4`
- **Scope:** context
- **CVSS Vector:** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Description:** Legacy bug in unchanged file.
- **Recommendation:** Fix caller.
"""


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "app").mkdir()
    (repo / "app" / "a.py").write_text("line1\nline2\nline3\nquery = 'SELECT ' + x\n", encoding="utf-8")
    (repo / "app" / "b.py").write_text("line1\nline2\nline3\nhtml = f'<p>{x}</p>'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")


def test_resolve_changed_since_merge_base_renames_and_errors(tmp_path):
    non_git = tmp_path / "plain"
    non_git.mkdir()
    with pytest.raises(ChangedScopeError):
        resolve_changed_since(non_git, "main")

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    with pytest.raises(ChangedScopeError):
        resolve_changed_since(repo, "refs/heads/does-not-exist")
    with pytest.raises(ChangedScopeError):
        resolve_changed_since(repo, "--all")

    # Branch off initial commit, advance main separately, then rename + edit on feature branch
    _git(repo, "checkout", "-b", "feat")
    _git(repo, "mv", "app/a.py", "app/a_renamed.py")
    (repo / "app" / "c.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "rename and add c")

    _git(repo, "checkout", "main")
    (repo / "unrelated_on_main.txt").write_text("main advance\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "main moved forward")

    _git(repo, "checkout", "feat")
    changed = resolve_changed_since(repo, "main")
    # Merge-base ignores unrelated_on_main.txt; --no-renames reports both old & new path
    assert changed == ["app/a.py", "app/a_renamed.py", "app/c.py"]


def test_resolve_changed_since_is_relative_to_a_subdirectory_target(tmp_path):
    # A monorepo scan targets one package directory; finding paths are relative to it.
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _git(repo, "checkout", "-b", "feat")
    (repo / "app" / "a.py").write_text("changed\n", encoding="utf-8")
    (repo / "outside.txt").write_text("not in the target\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "edit a.py and a file outside app/")
    (repo / "app" / "new.py").write_text("untracked\n", encoding="utf-8")

    assert resolve_changed_since(repo / "app", "main") == ["a.py", "new.py"]


@pytest.fixture
def ascii_locale():
    """A locale whose encoding is not UTF-8, like the Windows default."""
    previous = locale.setlocale(locale.LC_CTYPE)
    locale.setlocale(locale.LC_CTYPE, "C")
    yield
    locale.setlocale(locale.LC_CTYPE, previous)


def test_resolve_changed_since_reads_git_paths_as_utf8(tmp_path, ascii_locale):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _git(repo, "checkout", "-b", "feat")
    (repo / "app" / "café.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add a file with a non-ASCII name")
    (repo / "app" / "naïve.py").write_text("y = 1\n", encoding="utf-8")

    expected = ["app/café.py", "app/naïve.py"]
    assert resolve_changed_since(repo, "main") == expected
    assert _git_changed_files(repo, "main") == (expected, [])


def test_load_changed_files_reads_what_git_prints(tmp_path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _git(repo, "checkout", "-b", "feat")
    (repo / "app" / "café.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "app" / "plain name.py").write_text("y = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add files")
    printed = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=true", "diff", "--name-only", "main"],
        capture_output=True, check=True,
    ).stdout
    assert rb'"app/caf\303\251.py"' in printed

    files_list = tmp_path / "changed.txt"
    for content in (printed, b"\xef\xbb\xbf" + printed.replace(b"\n", b"\r\n")):
        files_list.write_bytes(content)
        changed = load_changed_files(files_list)
        assert changed == ["app/café.py", "app/plain name.py"]
        assert classify_finding_scope(["app/café.py"], changed) == "changed"


def test_load_changed_files_unquotes_only_git_quoting(tmp_path):
    files_list = tmp_path / "changed.txt"
    files_list.write_text(
        '"a\\tb.py"\n"say \\"hi\\".py"\nit\'s "x".py\n"\nsub\\303\\a.py\n', encoding="utf-8"
    )
    assert load_changed_files(files_list) == ["a\tb.py", 'say "hi".py', "it's \"x\".py", '"', "sub/303/a.py"]


def test_load_changed_files_and_render_prompt(tmp_path):
    files_list = tmp_path / "changed.txt"
    files_list.write_text("# comment\n./app/a.py\n\napp\\sub\\b.py\napp/a.py\n", encoding="utf-8")
    assert load_changed_files(files_list) == ["app/a.py", "app/sub/b.py"]
    with pytest.raises(ChangedScopeError):
        load_changed_files(tmp_path / "missing.txt")

    prompt = render_prompt(
        load_skill("sast"),
        TargetContext(kind="local", local_path=tmp_path, display_source="repo"),
        changed_files=["app/a.py", "app/c.py"],
    )
    assert "Changed files (PR / diff scope)" in prompt
    assert "- `app/a.py`" in prompt
    assert "Scope:** context" in prompt


def test_diff_scan_leaves_out_of_scope_findings_open_and_honors_fail_scope(tmp_path, monkeypatch):
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git(repo_dir, "checkout", "-b", "pr-branch")
    (repo_dir / "app" / "c.py").write_text("new_file = True\n", encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "add c.py")

    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.runner._try_cloud_sync", lambda *a, **kw: None)

    reports = iter([_SAST_TWO_FILES, _SAST_CONTEXT_AND_CHANGED])
    prompts_seen: list[str] = []

    class FakeAdapter:
        name = "claude"
        model_flag = None
        supports_model = False

        def configure_model(self, model):
            pass

        def configure_max_input_tokens(self, limit):
            pass

        def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
            prompts_seen.append(prompt)
            return AgentResult(
                agent="claude",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=0.5,
                timed_out=False,
                status="success",
                raw_report=next(reports),
            )

    monkeypatch.setattr("secfoo.runner.get_adapter", lambda _aid: FakeAdapter())

    # 1. Full scan opens F1 (app/a.py) and F2 (app/b.py)
    full_outcomes = execute_runs(
        skill_ids=["sast"], target=str(repo_dir), confluence_urls=[], agent_id="claude", depth="quick"
    )
    assert len(full_outcomes) == 1
    with RunRepository() as repo:
        open_before = repo.list_sast_findings(status="open")
        assert len(open_before) == 2

    # 2. Diff-scoped run against main (changed: app/c.py only): reports a context finding in app/b.py
    # F1 in untouched app/a.py MUST remain open!
    diff_outcomes = execute_runs(
        skill_ids=["sast"],
        target=str(repo_dir),
        confluence_urls=[],
        agent_id="claude",
        depth="quick",
        changed_since="main",
    )
    assert "app/c.py" in prompts_seen[-1]
    assert diff_outcomes[0].findings[0]["scope"] == "context"

    with RunRepository() as repo:
        open_after = {f.location_file: f.status for f in repo.list_sast_findings()}
        assert open_after["app/a.py"] == "open"
        assert open_after["app/b.py"] == "open"

    # CLI fail-scope behavior over the diff outcome
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **_kw: diff_outcomes)
    r_all = cli.invoke(app, ["run", "--skill", "sast", "--target", str(repo_dir), "--fail-on", "high", "--fail-scope", "all"])
    assert r_all.exit_code == EXIT_GATE_FAILED

    r_changed = cli.invoke(app, ["run", "--skill", "sast", "--target", str(repo_dir), "--fail-on", "high", "--fail-scope", "changed"])
    assert r_changed.exit_code == 0


def test_changed_since_bad_ref_errors_before_running_agent(tmp_path, monkeypatch):
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    called = []
    monkeypatch.setattr("secfoo.runner.get_adapter", lambda _aid: called.append(True))

    res = cli.invoke(app, ["run", "--skill", "sast", "--target", str(repo_dir), "--changed-since", "no-such-ref"])
    assert res.exit_code != 0
    assert "does not exist" in res.output
    assert called == []


def test_baseline_lifecycle_write_gate_expiry_check_sarif_jsonl_and_dashboard(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/repo", "acme/repo", "github")
        ru1 = repo.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[])
        repo.complete_run(
            ru1, status="success", exit_code=0, duration_seconds=1.0,
            report_path=None, prompt_path=None, stderr_excerpt=None, high_count=2,
        )
        r1 = repo.get_run(ru1)
        repo.upsert_sast_finding(
            project_id=pid, fingerprint="fp-open-1", run_id=r1.id, current_ref="F1",
            title="SQLi in alpha", severity="High", cwe="CWE-89", owasp="A03:2021",
            verdict="Confirmed", location_file="app/a.py", location_line="4",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cvss_score=9.1,
        )
        repo.upsert_sast_finding(
            project_id=pid, fingerprint="fp-new-2", run_id=r1.id, current_ref="F2",
            title="New High Bug", severity="High", cwe="CWE-79", owasp="A03:2021",
            verdict="Confirmed", location_file="app/b.py", location_line="9",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cvss_score=8.2,
        )

    baseline_path = tmp_path / ".secfoo" / "baseline.json"
    future_day = (date.today() + timedelta(days=30)).isoformat()
    past_day = (date.today() - timedelta(days=2)).isoformat()

    # Write baseline from DB with 1 finding (simulate filtering or write all then keep fp-open-1)
    with RunRepository() as repo:
        items = [x for x in repo.list_findings_for_baseline(status="open") if x["fingerprint"] == "fp-open-1"]
    write_baseline(baseline_path, items, reason="Accepted legacy risk", expires=future_day)
    _, active, expired = load_baseline(baseline_path)
    assert "fp-open-1" in active and not expired

    # CLI baseline write + check roundtrip
    cli_baseline = tmp_path / ".secfoo" / "all.json"
    res_write = cli.invoke(app, ["findings", "baseline", "write", str(cli_baseline), "--reason", "Legacy", "--expires", future_day])
    assert res_write.exit_code == 0
    assert "2 open finding(s)" in res_write.output

    # Close fp-open-1 and verify `baseline check` flags it as prunable
    with RunRepository() as repo:
        ru2 = repo.create_run(project_id=pid, skill_id="sast", skill_name="SAST", agent_id="claude", confluence_urls=[])
        repo.complete_run(ru2, status="success", exit_code=0, duration_seconds=0.5, report_path=None, prompt_path=None, stderr_excerpt=None)
        r2 = repo.get_run(ru2)
        repo.close_stale_sast_findings(project_id=pid, run_id=r2.id, seen_fingerprints=["fp-new-2"], closed_at="2026-11-29T00:00:00Z")
    res_check = cli.invoke(app, ["findings", "baseline", "check", str(cli_baseline), "--json"])
    assert res_check.exit_code == 0
    check_doc = json.loads(res_check.output)
    assert any(entry["fingerprint"] == "fp-open-1" for entry in check_doc["stale_closed"])

    # Reopen fp-open-1 for SARIF/JSONL export & --fail-on gate testing
    with RunRepository() as repo:
        repo.upsert_sast_finding(
            project_id=pid, fingerprint="fp-open-1", run_id=r2.id, current_ref="F1",
            title="SQLi in alpha", severity="High", cwe="CWE-89", owasp="A03:2021",
            verdict="Confirmed", location_file="app/a.py", location_line="4",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cvss_score=9.1,
        )

    # Export SARIF with baseline -> fp-open-1 unchanged, fp-new-2 new, valid against schema
    sarif_res = cli.invoke(app, ["findings", "export", "--format", "sarif", "--baseline", str(baseline_path)])
    assert sarif_res.exit_code == 0
    sarif_doc = json.loads(sarif_res.output)
    SARIF_VALIDATOR.validate(sarif_doc)
    states = {r["message"]["text"].splitlines()[0]: r.get("baselineState") for r in sarif_doc["runs"][0]["results"]}
    assert states == {"SQLi in alpha": "unchanged", "New High Bug": "new"}

    # Export JSONL with baseline -> baseline object attached cleanly
    jsonl_res = cli.invoke(app, ["findings", "export", "--format", "jsonl", "--baseline", str(baseline_path)])
    assert jsonl_res.exit_code == 0
    jsonl_rows = {json.loads(line)["fingerprint"]: json.loads(line) for line in jsonl_res.output.strip().splitlines()}
    assert jsonl_rows["fp-open-1"]["baseline"] == {"expires": future_day, "reason": "Accepted legacy risk"}
    assert "baseline" not in jsonl_rows["fp-new-2"]

    # CLI run --baseline gate test (active baseline excludes fp-open-1; expired baseline counts it again)
    from secfoo.runner import RunOutcome

    outcome = RunOutcome(
        run_uuid="u1",
        skill_id="sast",
        skill_name="SAST",
        agent_id="claude",
        status="success",
        exit_code=0,
        duration_seconds=1.0,
        report_path=None,
        high_count=1,
        project_id=pid,
        findings=(
            {"fingerprint": "fp-open-1", "skill_id": "sast", "severity": "high", "title": "SQLi in alpha", "scope": "changed"},
        ),
    )
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **_kw: [outcome])
    monkeypatch.setattr("secfoo.cli._detect_agent", lambda: "claude")

    run_ok = cli.invoke(app, ["run", "--skill", "sast", "--agent", "claude", "--target", ".", "--fail-on", "high", "--baseline", str(baseline_path)])
    assert run_ok.exit_code == 0

    # Dashboard shows "Accepted in baseline" after run applied baseline
    client = TestClient(create_app())
    assert "Accepted in baseline" in client.get("/activities/sast/findings").text
    assert "Accepted in baseline" in client.get("/activities/sast/findings/fp-open-1").text

    # Expired baseline entry counts again and is listed
    write_baseline(baseline_path, items, reason="Expired", expires=past_day)
    run_exp = cli.invoke(app, ["run", "--skill", "sast", "--agent", "claude", "--target", ".", "--fail-on", "high", "--baseline", str(baseline_path)])
    assert run_exp.exit_code == EXIT_GATE_FAILED
    assert "Expired baseline entries" in run_exp.output
    assert "fp-open-1" in run_exp.output

    # Verify check_baseline reports expired entry
    b_obj, _, _ = load_baseline(baseline_path)
    with RunRepository() as repo:
        chk = check_baseline(b_obj, repo.list_findings_for_baseline(status=None))
    assert len(chk["expired"]) == 1

    # Verify sarif helper pure baseline_active option
    pure = findings_to_sarif([{"skill_id": "sast", "title": "T"}], baseline_active=True)
    SARIF_VALIDATOR.validate(pure)
    assert pure["runs"][0]["results"][0]["baselineState"] == "new"


_F1_ROW = (
    "| F1 | SQLi in alpha | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/a.py:4` | Confirmed |\n"
)


def _fake_sast_run(tmp_path, monkeypatch, report):
    """The `secfoo run --fail-on high` arguments for a scan whose agent returns `report`."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.runner._try_cloud_sync", lambda *a, **kw: None)
    (tmp_path / "src").mkdir()
    write_baseline(tmp_path / "baseline.json", [])

    class FakeAdapter:
        name = "claude"
        model_flag = None
        supports_model = False

        def configure_model(self, model):
            pass

        def configure_max_input_tokens(self, limit):
            pass

        def run(self, prompt, *, workdir, timeout=None, prev_commit=None):
            return AgentResult(
                agent="claude", exit_code=0, stdout="", stderr="", duration_seconds=0.5,
                timed_out=False, status="success", raw_report=report,
            )

    monkeypatch.setattr("secfoo.runner.get_adapter", lambda _aid: FakeAdapter())
    return ["run", "--skill", "sast", "--agent", "claude", "--target", "src", "--fail-on", "high"]


@pytest.mark.parametrize("options", [["--baseline", "baseline.json"], ["--fail-scope", "changed"]], ids=["baseline", "scope"])
@pytest.mark.parametrize(
    "f1_row",
    ["", _F1_ROW.replace(" High ", " **High** "), _F1_ROW.replace(" A03:2021 |", "")],
    ids=["no-row", "bold-severity", "missing-column"],
)
def test_finding_without_a_readable_register_row_still_fails_the_gate(tmp_path, monkeypatch, f1_row, options):
    # F1 is the only High finding; F2 has a normal row below the threshold.
    report = _SAST_TWO_FILES.replace(_F1_ROW, f1_row)
    report = report.replace("XSS in beta | High", "XSS in beta | Low").replace("[HIGH] F2", "[LOW] F2")
    command = _fake_sast_run(tmp_path, monkeypatch, report)

    plain = cli.invoke(app, command)
    assert plain.exit_code == EXIT_GATE_FAILED, plain.output
    result = cli.invoke(app, [*command, *options])
    assert result.exit_code == EXIT_GATE_FAILED, result.output
    assert "1 finding(s) at or above threshold" in result.output


@pytest.mark.parametrize("heading", ["[**HIGH**]", "**[HIGH]**", "[ HIGH ]"])
def test_bold_or_padded_finding_heading_fails_the_gate(tmp_path, monkeypatch, heading):
    # F1 is the only High finding, and only its heading says so.
    report = _SAST_TWO_FILES.replace(_F1_ROW, "").replace("[HIGH] F1", f"{heading} F1")
    report = report.replace("XSS in beta | High", "XSS in beta | Low").replace("[HIGH] F2", "[LOW] F2")
    command = _fake_sast_run(tmp_path, monkeypatch, report)

    for options in ([], ["--fail-scope", "changed"]):
        result = cli.invoke(app, [*command, *options])
        assert result.exit_code == EXIT_GATE_FAILED, result.output
        assert "1 finding(s) at or above threshold" in result.output


def test_finding_without_a_location_does_not_take_the_next_findings(tmp_path, monkeypatch):
    # F1 has no location, so it stays in scope. F2 is in a file that did not change.
    report = _SAST_TWO_FILES.replace(_F1_ROW, "").replace(" | **Location:** `app/a.py:4`", "")
    report = report.replace("XSS in beta | High", "XSS in beta | Low").replace("[HIGH] F2", "[**LOW**] F2")
    command = _fake_sast_run(tmp_path, monkeypatch, report)
    (tmp_path / "changed.txt").write_text("app/a.py\n")

    result = cli.invoke(app, [*command, "--fail-scope", "changed", "--changed-files", "changed.txt"])
    assert result.exit_code == EXIT_GATE_FAILED, result.output
    assert "1 finding(s) at or above threshold" in result.output


def test_action_yml_exposes_changed_only_and_baseline_inputs():
    action = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8"))
    inputs = action["inputs"]
    assert "changed-only" in inputs
    assert "baseline" in inputs


def test_model_scope_tag_cannot_downgrade_a_finding_in_a_changed_file():
    changed = ["app/a.py"]
    # The path decides: a `Scope: context` tag on a changed file is ignored.
    assert classify_finding_scope(["app/a.py"], changed, explicit_scope="context") == "changed"
    assert classify_finding_scope(["app/b.py"], changed, explicit_scope="changed") == "context"
    # Without a location the tag is all there is.
    assert classify_finding_scope([], changed, explicit_scope="context") == "context"
    assert classify_finding_scope([], changed) == "changed"
    # A full scan has no context findings.
    assert classify_finding_scope(["app/b.py"], None, explicit_scope="context") == "changed"


@pytest.mark.parametrize(
    ("skill_id", "row"),
    [
        ("sast", "| F1 | SQLi | High | CWE-89 | A03:2021 | n/a | {location} | Confirmed |"),
        ("secret-scanning", "| S1 | API token | {location} | code | Looks live | High |"),
        ("prompt-review", "### [High] Missing check\n- **Location:** {location} (both callers)"),
    ],
)
@pytest.mark.parametrize(
    ("location", "scope"),
    [
        ("`app/b.py:4`, `app/a.py:9`", "changed"),
        ("`app/a.py:9`, `app/b.py:4`", "changed"),
        ("`app/b.py:4`, `app/c.py:9`", "context"),
        ("`app/b.py:4`", "context"),
        ("`app/a.py:9` (login handler)", "changed"),
        ("`app/a.py#L9`", "changed"),
        ("[app/a.py:9](app/a.py#L9)", "changed"),
        ("`/work/shop/app/a.py:9`", "changed"),
        ("`./app/a.py:9` (login handler)", "changed"),
        ("app/a.py:9 (`login`)", "changed"),
        ("`auth.login` in app/a.py:9", "changed"),
        ("`/app/a.py:9` (login handler)", "changed"),
        ("handler in `/app/a.py:9`", "changed"),
        ("`app/b.py:4` (not in app/a.py)", "context"),
        ("app/b.py:4 (`login`)", "context"),
        ("`old/app/a.py:9`, `app/a.pyi:9`, `app/a.py.bak:9`", "context"),
    ],
)
def test_scope_considers_every_location_of_a_finding(skill_id, row, location, scope):
    from secfoo.runner import _extract_run_findings

    report = f"## Findings Register\n\n{row.format(location=location)}\n"
    findings = _extract_run_findings(
        output_type=skill_id,
        skill_id=skill_id,
        report_text=report,
        workdir=Path("/work/shop"),
        changed_files=["app/a.py"],
    )
    assert [finding["scope"] for finding in findings] == [scope]


@pytest.mark.parametrize("location", [":app/a.py:4", "\\:app/a.py:4"])
def test_finding_without_a_readable_path_stays_in_scope(location):
    from secfoo.runner import _extract_run_findings

    findings = _extract_run_findings(
        output_type="prompt-review",
        skill_id="prompt-review",
        report_text=f"### [High] Missing check\n- **Location:** {location}\n",
        workdir=None,
        changed_files=["app/a.py"],
    )
    assert [finding["scope"] for finding in findings] == ["changed"]


@pytest.mark.parametrize("version", ["abc", [1], {"v": 1}])
def test_load_baseline_rejects_non_integer_version(tmp_path, version):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": version, "entries": []}), encoding="utf-8")
    with pytest.raises(BaselineError, match="version"):
        load_baseline(path)


def test_load_baseline_rejects_overflowing_version(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text('{"version": 1e309, "entries": []}', encoding="utf-8")
    with pytest.raises(BaselineError, match="version"):
        load_baseline(path)
