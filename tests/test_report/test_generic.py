"""Unit tests for the generic OUTPUT_CONTRACT extractor (#92)."""
from __future__ import annotations

from secfoo.report.generic import (
    extract_generic_report,
    fingerprint_for_generic_finding,
    normalize_generic_severity,
)

_VALID_REPORT = """# Custom Review Report

## Summary
Overall summary of findings.
**Overall risk rating:** High

## Findings Register
| ID | Finding | Severity | CWE | Verdict |
|----|---------|----------|-----|---------|
| F1 | Missing auth check on export | High | CWE-862 | Confirmed |
| F2 | Verbose error leak | Low | Unverified | Conditional (only in debug) |

## Findings

### [HIGH] F1: Missing auth check on export
**Verdict:** Confirmed
**Location:** `api/export.py:18`
Users can export records without a role check.

### [LOW] F2: Verbose error leak
**Verdict:** Conditional (only in debug)
Stack traces are returned when DEBUG=True.
"""

_FOUR_COL_REPORT = """# Deployment Readiness Report

## Summary
**Overall risk rating:** Medium

## Findings Register
| ID | Finding | Severity | Verdict |
|----|---------|----------|---------|
| F1 | Missing readiness probe | Medium | Confirmed |

## Findings
### [MEDIUM] F1: Missing readiness probe
**CWE:** CWE-703
**Verdict:** Confirmed
Add `/readyz` before cutover.
"""


def test_extract_valid_contract_report():
    ext = extract_generic_report(_VALID_REPORT, skill_id="custom-review")
    assert ext.contract_valid is True
    assert ext.overall_rating == "high"
    assert len(ext.findings) == 2
    f1, f2 = ext.findings
    assert f1["id"] == "F1"
    assert f1["title"] == "Missing auth check on export"
    assert f1["severity"] == "high"
    assert f1["cwe"] == "CWE-862"
    assert f1["verdict"] == "Confirmed"
    assert "api/export.py:18" in f1["body"]

    assert f2["id"] == "F2"
    assert f2["cwe"] == ""
    assert f2["verdict"] == "Conditional"


def test_extract_four_column_register_and_detail_cwe():
    ext = extract_generic_report(_FOUR_COL_REPORT, skill_id="deployment-readiness")
    assert ext.contract_valid is True
    assert ext.overall_rating == "medium"
    assert len(ext.findings) == 1
    assert ext.findings[0]["cwe"] == "CWE-703"
    assert ext.findings[0]["verdict"] == "Confirmed"


def test_extract_drifted_headings_without_register_table():
    md = """# Custom Skill Report

## Summary
**Overall risk rating:** Urgent

## Findings
### [Urgent] Unencrypted webhook secret
**CWE:** CWE-312
**Verdict:** Confirmed
Stored in plaintext config.

### [Informational] Extra telemetry enabled
Logs include timing.
"""
    ext = extract_generic_report(md, skill_id="webhook-audit")
    assert ext.contract_valid is True
    assert ext.overall_rating == "urgent"
    assert [f["severity"] for f in ext.findings] == ["urgent", "info"]
    assert ext.findings[0]["cwe"] == "CWE-312"


def test_extract_malformed_or_off_format_reports_marked_invalid():
    assert extract_generic_report("", skill_id="custom").contract_valid is False
    off_format = "# Something Random\n\nAll services looked okay to me."
    ext = extract_generic_report(off_format, skill_id="custom")
    assert ext.contract_valid is False
    assert ext.findings == []


def test_extract_clean_zero_finding_report_is_valid():
    clean = """# Deployment Readiness Report

## Summary
**Overall risk rating:** Low

## Findings Register
No findings identified.

## Findings
No findings.
"""
    ext = extract_generic_report(clean, skill_id="deployment-readiness")
    assert ext.contract_valid is True
    assert ext.overall_rating == "low"
    assert ext.findings == []


def test_fingerprint_stability_and_custom_severity_normalization():
    assert normalize_generic_severity("`Informational`") == "info"
    assert normalize_generic_severity("Blocker") == "blocker"
    fp_a = fingerprint_for_generic_finding("s1", title="Missing   Check", cwe="cwe-862")
    fp_b = fingerprint_for_generic_finding("s1", title="missing check", cwe="CWE-862")
    assert fp_a == fp_b
    assert fp_a != fingerprint_for_generic_finding("s2", title="Missing Check", cwe="CWE-862")
