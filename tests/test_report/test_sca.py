from __future__ import annotations

import re

import pytest

from secfoo.report.sca import (
    extract_cve_by_dependency_id,
    extract_dependency_inventory_rows,
    extract_narrative_by_dependency_id,
    extract_risk_register_rows,
    findings_with_fingerprints,
    inventory_lookup,
    osv_keys_for_report,
    resolve_ecosystem,
)
from secfoo.runner import update_sca_findings
from secfoo.storage.repository import RunRepository

SAMPLE_REPORT = """\
# SCA Report — Reachability & Upgrade Triage

## 1. Executive Summary
Test summary. **Overall risk rating:** High

## 2. Dependency Inventory

| Package | Version | Direct/Transitive | Ecosystem | Source manifest |
|---------|---------|--------------------|-----------|------------------|
| aiohttp | 3.8.0 | Direct | Python | requirements.txt |
| @babel/core | 7.0.0-beta.1 | Direct | Node.js | package.json |
| some-alpine-pkg | 1.0.0 | Direct | Alpine | Dockerfile |

## 3. Version Hygiene
No notable issues.

## 4. Risk Register

| ID | Package | Version | Issue | Severity | Reachability | Fixed in |
|----|---------|---------|-------|----------|---------------|----------|
| D1 | aiohttp | 3.8.0 | Invalid IPv6 URL DoS class issue | High | Reachable | 3.8.1 |
| D2 | @babel/core | 7.0.0-beta.1 | prototype pollution class issue | Medium | Conditionally reachable | 7.0.1 |
| D3 | ghost-package | 9.9.9 | unverified class issue, not in inventory | Low | Not reachable | unknown |
| D4 | some-alpine-pkg | 1.0.0 | unverified issue class | Medium | Reachable | unknown |

## 5. Detailed Findings

### [HIGH] D1: aiohttp@3.8.0 — Invalid IPv6 URL DoS
- **Package / version:** aiohttp 3.8.0, **CVE:** CVE-2022-33124, **Severity:** High
- **Reachability:** Reachable, evidence at app.py:42
- **Fixed in:** 3.8.1, patch bump
- **Breaking changes:** none expected
- **Recommendation:** upgrade to 3.8.1

### [MEDIUM] D2: @babel/core@7.0.0-beta.1 — prototype pollution class issue
- **Package / version:** @babel/core 7.0.0-beta.1, **CVE:** unverified, **Severity:** Medium
- **Reachability:** Conditionally reachable, evidence at build.js:10
- **Fixed in:** 7.0.1, minor bump
- **Breaking changes:** none expected
- **Recommendation:** upgrade to 7.0.1

### [LOW] D3: ghost-package@9.9.9 — unverified class issue, not in inventory
- **Package / version:** ghost-package 9.9.9, **CVE:** unverified, **Severity:** Low
- **Reachability:** Not reachable, no call site found
- **Fixed in:** unknown
- **Breaking changes:** none expected
- **Recommendation:** monitor upstream

### [MEDIUM] D4: some-alpine-pkg@1.0.0 — unverified issue class
- **Package / version:** some-alpine-pkg 1.0.0, **CVE:** unverified, **Severity:** Medium
- **Reachability:** Reachable, evidence at Dockerfile:3
- **Fixed in:** unknown
- **Breaking changes:** none expected
- **Recommendation:** review base image

## 6. Reachability Summary
| Package | Affected API | Called from | Verdict |
|---------|--------------|-------------|---------|
| aiohttp | URL parser | app.py:42 | Reachable |

## 7. Upgrade Plan
P0: none.

## 8. Supply-Chain Hygiene
No install-time scripts observed.
"""


def test_extract_dependency_inventory_rows_parses_all_columns():
    rows = extract_dependency_inventory_rows(SAMPLE_REPORT)
    assert len(rows) == 3
    assert rows[0] == {
        "package": "aiohttp",
        "version": "3.8.0",
        "directness": "Direct",
        "ecosystem": "Python",
        "source_manifest": "requirements.txt",
    }
    # Scoped npm package name (contains "@" and would contain "/" too,
    # e.g. "@babel/core" -- no "/" here only because this fixture package
    # has none, but the pipe-delimited cell regex doesn't care either way).
    assert rows[1]["package"] == "@babel/core"
    assert rows[1]["version"] == "7.0.0-beta.1"
    assert rows[1]["ecosystem"] == "Node.js"
    assert rows[2]["ecosystem"] == "Alpine"


def test_extract_dependency_inventory_rows_skips_header_and_separator():
    rows = extract_dependency_inventory_rows(SAMPLE_REPORT)
    packages = {r["package"] for r in rows}
    assert "Package" not in packages
    assert not any(set(p) <= {"-", ":", " "} for p in packages)


def test_extract_dependency_inventory_rows_empty_for_reports_without_section():
    assert extract_dependency_inventory_rows("# R\n\nNo dependency table here.\n") == []


def test_extract_risk_register_rows_parses_all_columns():
    rows = extract_risk_register_rows(SAMPLE_REPORT)
    assert len(rows) == 4
    assert rows[0] == {
        "id": "D1",
        "package": "aiohttp",
        "version": "3.8.0",
        "issue": "Invalid IPv6 URL DoS class issue",
        "severity": "High",
        "reachability": "Reachable",
        "fixed_in": "3.8.1",
    }
    assert rows[1]["reachability"] == "Conditionally reachable"


def test_extract_risk_register_rows_includes_row_whose_package_is_not_in_inventory():
    """D3's package ("ghost-package") never appears in the Dependency
    Inventory table above -- extraction itself must still return it
    as-is; it's the dashboard builder's job to notice the missing join
    and mark ecosystem unknown, not this module's.
    """
    rows = extract_risk_register_rows(SAMPLE_REPORT)
    d3 = next(r for r in rows if r["id"] == "D3")
    assert d3["package"] == "ghost-package"

    inventory_packages = {r["package"] for r in extract_dependency_inventory_rows(SAMPLE_REPORT)}
    assert "ghost-package" not in inventory_packages


def test_extract_risk_register_rows_empty_for_reports_without_section():
    assert extract_risk_register_rows("# R\n\nNo risk register here.\n") == []


def test_extract_cve_by_dependency_id_maps_ids_to_report_text():
    result = extract_cve_by_dependency_id(SAMPLE_REPORT)
    assert result == {
        "D1": "CVE-2022-33124",
        "D2": "unverified",
        "D3": "unverified",
        "D4": "unverified",
    }


def test_extract_cve_by_dependency_id_empty_for_reports_without_section():
    assert extract_cve_by_dependency_id("# R\n\nNo detailed findings here.\n") == {}


def test_extract_cve_by_dependency_id_ignores_prose_mentions_outside_a_block():
    text = (
        "# R\n\n## 5. Detailed Findings\n\n"
        "Prose here might mention **CVE:** CVE-9999-0000 without a heading above it.\n"
    )
    assert extract_cve_by_dependency_id(text) == {}


def test_extract_narrative_by_dependency_id_parses_evidence_and_recommendation():
    result = extract_narrative_by_dependency_id(SAMPLE_REPORT)
    assert result["D1"]["reachability_evidence"] == "Reachable, evidence at app.py:42"
    assert result["D1"]["recommendation"] == "upgrade to 3.8.1"
    assert result["D2"]["reachability_evidence"] == "Conditionally reachable, evidence at build.js:10"
    assert result["D3"]["recommendation"] == "monitor upstream"


def test_extract_narrative_by_dependency_id_empty_for_reports_without_section():
    assert extract_narrative_by_dependency_id("# R\n\nNo detailed findings here.\n") == {}


def test_inventory_lookup_keys_by_lowercased_package_and_exact_version():
    lookup = inventory_lookup(SAMPLE_REPORT)
    assert lookup[("aiohttp", "3.8.0")] == "Python"
    assert lookup[("@babel/core", "7.0.0-beta.1")] == "Node.js"


def test_resolve_ecosystem_recognized_value():
    lookup = inventory_lookup(SAMPLE_REPORT)
    ecosystem_raw, ecosystem_osv = resolve_ecosystem("aiohttp", "3.8.0", lookup)
    assert ecosystem_raw == "Python"
    assert ecosystem_osv == "PyPI"


def test_resolve_ecosystem_unrecognized_value_never_guesses():
    lookup = inventory_lookup(SAMPLE_REPORT)
    ecosystem_raw, ecosystem_osv = resolve_ecosystem("some-alpine-pkg", "1.0.0", lookup)
    assert ecosystem_raw == "Alpine"
    assert ecosystem_osv is None


def test_resolve_ecosystem_package_absent_from_inventory():
    lookup = inventory_lookup(SAMPLE_REPORT)
    ecosystem_raw, ecosystem_osv = resolve_ecosystem("ghost-package", "9.9.9", lookup)
    assert ecosystem_raw is None
    assert ecosystem_osv is None


def test_osv_keys_for_report_returns_only_recognized_ecosystems():
    keys = osv_keys_for_report(SAMPLE_REPORT)
    # D1 (aiohttp/Python), D2 (@babel/core/Node.js) recognize; D3 (not in
    # inventory) and D4 (Alpine, unrecognized) must never be included.
    assert keys == {("PyPI", "aiohttp", "3.8.0"), ("npm", "@babel/core", "7.0.0-beta.1")}


def test_osv_keys_for_report_empty_for_reports_without_a_risk_register():
    assert osv_keys_for_report("# R\n\nNo risk register.\n") == set()


def _with_code_spans(report: str) -> str:
    """The same report with names, versions and CVE IDs written as `code`."""
    report = re.sub(r"^\| (D\d+) \| ([^|]+) \| ([^|]+) \|", r"| \1 | `\2` | `\3` |", report, flags=re.MULTILINE)
    return re.sub(r"(CVE-\d{4}-\d+)", r"`\1`", report)


def test_code_spans_in_cells_are_not_part_of_the_name():
    report = _with_code_spans(SAMPLE_REPORT)
    assert "| D1 | `aiohttp` | `3.8.0` |" in report and "**CVE:** `CVE-2022-33124`," in report

    assert extract_risk_register_rows(report) == extract_risk_register_rows(SAMPLE_REPORT)
    assert osv_keys_for_report(report) == osv_keys_for_report(SAMPLE_REPORT)
    assert extract_cve_by_dependency_id(report)["D1"] == "CVE-2022-33124"
    # Other wording of the same finding must not open a second one.
    assert [row["fingerprint"] for row in findings_with_fingerprints(report)] == [
        row["fingerprint"] for row in findings_with_fingerprints(SAMPLE_REPORT)
    ]


def test_code_spans_in_the_dependency_inventory():
    report = SAMPLE_REPORT.replace("| aiohttp | 3.8.0 | Direct | Python |", "| `aiohttp` | `3.8.0` | Direct | `Python` |")
    assert inventory_lookup(report) == inventory_lookup(SAMPLE_REPORT)
    assert osv_keys_for_report(report) == osv_keys_for_report(SAMPLE_REPORT)


def test_code_inside_a_longer_cell_is_kept():
    report = SAMPLE_REPORT.replace("Invalid IPv6 URL DoS class issue", "`yarl` parses `URL`").replace(
        "| Reachable | 3.8.1 |", "| Reachable | `3.8.1` or later |"
    )
    row = extract_risk_register_rows(report)[0]
    assert (row["issue"], row["fixed_in"]) == ("`yarl` parses `URL`", "`3.8.1` or later")


def test_an_open_finding_stored_with_backticks_keeps_its_row(tmp_path):
    report = _with_code_spans(SAMPLE_REPORT)
    rows = findings_with_fingerprints(report)
    assert all(row["legacy_fingerprint"] != row["fingerprint"] for row in rows)
    assert all(row["legacy_fingerprint"] == row["fingerprint"] for row in findings_with_fingerprints(SAMPLE_REPORT))

    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    project_id = repo.upsert_project(identifier=str(tmp_path), display_name="x", kind="local")
    run_id = repo.get_run(
        repo.create_run(
            project_id=project_id, skill_id="sca-reachability", skill_name="SCA", agent_id="claude", confluence_urls=[]
        )
    ).id
    repo.upsert_sca_finding(
        project_id=project_id, fingerprint=rows[0]["legacy_fingerprint"], run_id=run_id, current_ref="D1",
        package="`aiohttp`", version="`3.8.0`", severity="High",
    )
    (before,) = repo.list_sca_findings()

    update_sca_findings(repo, project_id=project_id, run_id=run_id, report_text=report)

    after = {finding.id: finding for finding in repo.list_sca_findings()}
    repo.close()
    assert len(after) == len(rows)
    assert after[before.id].status == "open"
    assert (after[before.id].package, after[before.id].version) == ("aiohttp", "3.8.0")


def _two_issues(first: str, second: str) -> str:
    return f"""\
## 2. Dependency Inventory

| Package | Version | Direct/Transitive | Ecosystem | Source manifest |
|---------|---------|-------------------|-----------|-----------------|
| lodash | 4.17.15 | Direct | npm | package.json |

## 4. Risk Register

| ID | Package | Version | Issue | Severity | Reachability | Fixed in |
|----|---------|---------|-------|----------|--------------|----------|
| D1 | lodash | 4.17.15 | {first} | High | Reachable | 4.17.21 |
| D2 | lodash | 4.17.15 | {second} | Low | Not reachable | 4.17.19 |
"""


@pytest.mark.parametrize("first, second", [
    ("프로토타입 오염", "정규식 서비스 거부"),
    ("原型污染", "命令注入"),
    ("lodash 프로토타입 오염", "lodash 명령 주입"),
], ids=["korean", "chinese", "mixed"])
def test_issues_in_a_non_latin_script_stay_separate(tmp_path, first, second):
    """Only ASCII letters and digits went into the key, so these two issues of
    one package got the same fingerprint and one of them was lost."""
    report = _two_issues(first, second)
    repo = RunRepository(db_path=tmp_path / "db.sqlite")
    project_id = repo.upsert_project(identifier=str(tmp_path), display_name="x", kind="local")
    run_id = repo.get_run(
        repo.create_run(
            project_id=project_id, skill_id="sca-reachability", skill_name="SCA", agent_id="claude", confluence_urls=[]
        )
    ).id
    # What an earlier version stored: one row for both.
    legacy = findings_with_fingerprints(report)[0]["legacy_fingerprint"]
    repo.upsert_sca_finding(
        project_id=project_id, fingerprint=legacy, run_id=run_id, current_ref="D2",
        package="lodash", version="4.17.15", severity="Low",
    )

    for _ in range(2):  # a rescan finds the same two
        update_sca_findings(repo, project_id=project_id, run_id=run_id, report_text=report)
        findings = repo.list_sca_findings()
        assert sorted((f.issue, f.severity, f.status) for f in findings) == sorted(
            [(first, "High", "open"), (second, "Low", "open")]
        )
    repo.close()


def test_only_issue_texts_that_shared_a_key_get_a_new_fingerprint():
    for report in (_two_issues("prototype pollution", "ReDoS"), _two_issues("Déni de service", "Инъекция")):
        assert all(row["legacy_fingerprint"] == row["fingerprint"] for row in findings_with_fingerprints(report))
