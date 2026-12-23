"""A `|` inside a Markdown table cell is written `\\|`. A register row that
contains one is a normal row, not a row to skip or read shifted."""

import pytest

from secfoo.report import architecture, generic, sast, sca, secret_scanning
from secfoo.web.top_findings import _extract_third_party_findings


def _report(section: str, *rows: str) -> str:
    return "\n".join(["# Report", "", f"## 2. {section}", "", *rows, ""])


def test_sast_finding_with_an_escaped_pipe_is_kept():
    report = _report(
        "Findings Register",
        "| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |",
        "|----|---------|----------|-----|-------|-------------|----------|---------|",
        r"| F1 | Command injection in `cat $f \| grep x` | Critical | CWE-78 | A03 | AV:N | `app/a.py:10` | Confirmed |",
        "| F2 | SQL injection | High | CWE-89 | A03 | AV:N | `app/b.py:20` | Confirmed |",
    )

    first, second = sast.findings_with_fingerprints(report)

    assert first["title"] == "Command injection in `cat $f | grep x`"
    assert (first["severity"], first["cwe"], first["location_file"]) == ("Critical", "CWE-78", "app/a.py")
    assert second["title"] == "SQL injection"


def test_sca_rows_with_an_escaped_pipe_are_kept_and_joined():
    report = _report(
        "Dependency Inventory",
        "| Package | Version | Direct/Transitive | Ecosystem | Source manifest |",
        "|---------|---------|-------------------|-----------|-----------------|",
        r"| lodash | ^3 \|\| ^4 | Direct | npm | package.json |",
        "",
        "## 3. Risk Register",
        "",
        "| ID | Package | Version | Issue | Severity | Reachability | Fixed in |",
        "|----|---------|---------|-------|----------|--------------|----------|",
        r"| D1 | lodash | ^3 \|\| ^4 | Prototype pollution | High | Reachable | 4.17.21 |",
    )

    (finding,) = sca.findings_with_fingerprints(report)

    assert finding["version"] == "^3 || ^4"
    assert finding["ecosystem"] == "npm"


def test_secret_finding_with_an_escaped_pipe_is_kept():
    report = _report(
        "Findings Register",
        "| ID | Secret type | Location | Source | Validity | Severity |",
        "|----|-------------|----------|--------|----------|----------|",
        r"| S1 | Token in `echo $T \| docker login` | `ci.sh:4` | Working tree | Unknown | High |",
    )

    (row,) = secret_scanning.extract_findings_register_rows(report)

    assert row["secret_type"] == "Token in `echo $T | docker login`"
    assert row["severity"] == "High"


@pytest.mark.parametrize(
    ("header", "row"),
    [
        ("| ID | Finding | Severity | CWE | Verdict |", r"| F1 | Runs `a \| b` unquoted | High | CWE-78 | Confirmed |"),
        ("| ID | Finding | Severity | Verdict |", r"| F1 | Runs `a \| b` unquoted | High | Confirmed |"),
    ],
)
def test_generic_finding_with_an_escaped_pipe_keeps_its_columns(header, row):
    report = _report("Findings Register", header, "|---" * (header.count("|") - 1) + "|", row)

    (finding,) = generic.extract_generic_report(report, skill_id="custom").findings

    assert finding["title"] == "Runs `a | b` unquoted"
    assert finding["severity"] == "high"
    assert finding["verdict"] == "Confirmed"


def test_architecture_and_threat_rows_with_an_escaped_pipe_are_kept():
    findings = _report(
        "Findings Register", r"| A1 | Uses `a \| b` | High | Authorization | ISO 27001 A.9 | Confirmed |"
    )
    threats = _report(
        "Threat Register", r"| T1 | Runs `a \| b` | Injection | Data | B1 | Tampering | High | Open | none |"
    )

    assert architecture.extract_verdict_counts(findings)["confirmed"] == 1
    assert architecture.extract_root_causes(findings) == ["Authorization"]
    (threat,) = architecture.extract_threat_register_rows(threats)
    assert (threat["threat"], threat["severity"]) == ("Runs `a | b`", "High")


def test_third_party_finding_with_an_escaped_pipe_is_kept():
    report = _report("Findings", r"| V1 | Accepts `a \| b` | High | AIS | SOC 2 report |")

    (row,) = _extract_third_party_findings(report)

    assert (row["finding"], row["severity"]) == ("Accepts `a | b`", "High")
