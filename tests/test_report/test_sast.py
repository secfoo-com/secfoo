from __future__ import annotations

from secfoo.report.sast import (
    extract_description_by_id,
    extract_findings_register_rows,
    extract_recommendation_by_id,
    findings_with_fingerprints,
    fingerprint_for_row,
    parse_location,
)

SAMPLE_REPORT = """\
# SAST Report

## 1. Executive Summary
Test summary. **Overall risk rating:** High

## 2. Scope
Python, reviewed src/.

## 3. Findings Register
| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |
|----|---------|----------|-----|-------|-------------|----------|---------|
| F1 | SQL Injection via raw query | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/db.py:42` | Confirmed |
| F2 | Second SQLi sink in same file | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N | `app/db.py:120` | Confirmed |
| F3 | Reflected XSS in search page | Medium | CWE-79 | A03:2021 | AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N | `app/views.py:8` | Confirmed |
| F4 | Weak crypto, unverified impact | Low | unverified | unverified | AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N | `app/crypto.py` | Latent |

## 4. Detailed Findings

### [HIGH] F1: SQL Injection via raw query
- **Severity:** High, **CWE:** CWE-89, **OWASP:** A03:2021, **Verdict:** Confirmed
- **Location:** `app/db.py:42`
- **Description:** Untrusted search term concatenated directly into a raw SQL query.
- **Vulnerable code:** ```query = f"SELECT * FROM users WHERE name = '{name}'"```
- **Recommendation:** Use parameterized queries.

### [HIGH] F2: Second SQLi sink in same file
- **Severity:** High, **CWE:** CWE-89, **OWASP:** A03:2021, **Verdict:** Confirmed
- **Location:** `app/db.py:120`
- **Description:** A second, unrelated raw query built from an admin filter param.
- **Vulnerable code:** ```query = f"SELECT * FROM logs WHERE user = '{user}'"```
- **Recommendation:** Use parameterized queries here too.

### [MEDIUM] F3: Reflected XSS in search page
- **Severity:** Medium, **CWE:** CWE-79, **OWASP:** A03:2021, **Verdict:** Confirmed
- **Location:** `app/views.py:8`
- **Description:** Search term rendered without escaping.
- **Vulnerable code:** ```return f"<div>{query}</div>"```
- **Recommendation:** Escape output or use the template autoescaper.

### [LOW] F4: Weak crypto, unverified impact
- **Severity:** Low, **CWE:** unverified, **OWASP:** unverified, **Verdict:** Latent
- **Location:** `app/crypto.py`
- **Description:** MD5 used for a non-security checksum; latent, not currently reachable.
- **Vulnerable code:** ```digest = hashlib.md5(data).hexdigest()```
- **Recommendation:** Migrate to SHA-256 if this ever becomes security-relevant.

## 5. Taint Summary
| Source | Sink | Path | Sanitized? |
|--------|------|------|------------|
| HTTP request | SQL query | app/db.py:42 | No |

## 6. Remediation Roadmap
P0: F1, F2.

## 7. Code-Fix Appendix
```diff
- query = f"SELECT * FROM users WHERE name = '{name}'"
+ query = "SELECT * FROM users WHERE name = %s"
```
"""


def test_extract_findings_register_rows_parses_all_columns():
    rows = extract_findings_register_rows(SAMPLE_REPORT)
    assert len(rows) == 4
    assert rows[0] == {
        "id": "F1",
        "title": "SQL Injection via raw query",
        "severity": "High",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "location": "`app/db.py:42`",
        "verdict": "Confirmed",
    }


def test_extract_findings_register_rows_skips_header_and_separator():
    rows = extract_findings_register_rows(SAMPLE_REPORT)
    titles = {r["title"] for r in rows}
    assert "Finding" not in titles
    assert not any(set(t) <= {"-", ":", " "} for t in titles)


def test_extract_findings_register_rows_empty_for_reports_without_section():
    assert extract_findings_register_rows("# R\n\nNo findings register here.\n") == []


def test_extract_findings_register_rows_allows_unverified_cwe_and_owasp():
    rows = extract_findings_register_rows(SAMPLE_REPORT)
    f4 = next(r for r in rows if r["id"] == "F4")
    assert f4["cwe"] == "unverified"
    assert f4["owasp"] == "unverified"


def test_extract_description_by_id():
    result = extract_description_by_id(SAMPLE_REPORT)
    assert result["F1"] == "Untrusted search term concatenated directly into a raw SQL query."
    assert result["F3"] == "Search term rendered without escaping."


def test_extract_description_by_id_empty_for_reports_without_section():
    assert extract_description_by_id("# R\n\nNo detailed findings here.\n") == {}


def test_extract_recommendation_by_id():
    result = extract_recommendation_by_id(SAMPLE_REPORT)
    assert result["F1"] == "Use parameterized queries."
    assert result["F4"] == "Migrate to SHA-256 if this ever becomes security-relevant."


def test_bold_detail_heading_keeps_its_own_narrative():
    [row, *_] = findings_with_fingerprints(SAMPLE_REPORT.replace("### [HIGH] F1:", "### **[HIGH]** F1:"))
    assert row["description"] == "Untrusted search term concatenated directly into a raw SQL query."
    assert row["recommendation"] == "Use parameterized queries."


def test_finding_without_a_description_does_not_take_the_next_bold_findings():
    report = SAMPLE_REPORT.replace("### [HIGH] F2:", "### [**HIGH**] F2:").replace(
        "- **Description:** Untrusted search term concatenated directly into a raw SQL query.\n", ""
    )
    result = extract_description_by_id(report)
    assert "F1" not in result
    assert result["F2"] == "A second, unrelated raw query built from an admin filter param."


def test_parse_location_splits_file_and_line():
    assert parse_location("`app/db.py:42`") == ("app/db.py", "42")


def test_parse_location_handles_missing_line_number():
    assert parse_location("`app/crypto.py`") == ("app/crypto.py", None)


def test_parse_location_handles_no_backticks():
    assert parse_location("app/db.py:42") == ("app/db.py", "42")


def test_parse_location_takes_the_first_site_of_a_multi_location_cell():
    """A real finding can legitimately span more than one call site (e.g.
    a missing-auth finding citing both the app factory and the CLI flag
    that exposes it). Before #112 the whole cell became the path; now the
    first site is location_file/location_line and parse_locations() keeps
    every site, so nothing is dropped. Backticks (Markdown code-span
    syntax) are still stripped either way.
    """
    assert parse_location("`web/app.py:35`, `cli.py:308`") == ("web/app.py", "35")


def test_fingerprint_for_row_is_stable_for_identical_cwe_and_file_without_region_hash():
    row_a = {"cwe": "CWE-89", "location": "`app/db.py:42`"}
    row_b = {"cwe": "CWE-89", "location": "`app/db.py:99`"}  # line drift without region hash
    assert fingerprint_for_row(row_a) == fingerprint_for_row(row_b)


def test_fingerprint_for_row_differs_when_region_hash_differs():
    row = {"cwe": "CWE-89", "location": "`app/db.py:42`"}
    assert fingerprint_for_row(row, region_hash="aaa") != fingerprint_for_row(row, region_hash="bbb")


def test_fingerprint_for_row_differs_across_different_cwe_or_file():
    base = {"cwe": "CWE-89", "location": "`app/db.py:42`"}
    different_cwe = {"cwe": "CWE-79", "location": "`app/db.py:42`"}
    different_file = {"cwe": "CWE-89", "location": "`app/other.py:42`"}
    assert fingerprint_for_row(base) != fingerprint_for_row(different_cwe)
    assert fingerprint_for_row(base) != fingerprint_for_row(different_file)


def test_fingerprint_for_row_ignores_title_by_design():
    reworded = {"cwe": "CWE-89", "location": "`app/db.py:42`"}
    original = {"cwe": "CWE-89", "location": "`app/db.py:42`"}
    assert fingerprint_for_row(original) == fingerprint_for_row(reworded)


def test_findings_with_fingerprints_disambiguates_same_cwe_same_file_collision():
    """F1 and F2 are two genuinely different SQLi sinks, same CWE, same
    file -- must NOT collapse onto the same fingerprint.
    """
    results = findings_with_fingerprints(SAMPLE_REPORT)
    f1 = next(r for r in results if r["id"] == "F1")
    f2 = next(r for r in results if r["id"] == "F2")
    assert f1["fingerprint"] != f2["fingerprint"]


def test_findings_with_fingerprints_no_collision_case_gets_no_line_component():
    """F3 (XSS) and F4 (crypto) are the only findings of their respective
    CWEs -- their fingerprint must equal the plain no-line-bucket
    fingerprint, so a later run with the line shifted still matches.
    """
    results = findings_with_fingerprints(SAMPLE_REPORT)
    f3 = next(r for r in results if r["id"] == "F3")
    assert f3["fingerprint"] == fingerprint_for_row({"cwe": "CWE-79", "location": "`app/views.py:999`"})


def test_findings_with_fingerprints_includes_joined_narrative_and_location():
    results = findings_with_fingerprints(SAMPLE_REPORT)
    f1 = next(r for r in results if r["id"] == "F1")
    assert f1["location_file"] == "app/db.py"
    assert f1["location_line"] == "42"
    assert f1["description"] == "Untrusted search term concatenated directly into a raw SQL query."
    assert f1["recommendation"] == "Use parameterized queries."


def test_findings_with_fingerprints_empty_for_reports_without_a_findings_register():
    assert findings_with_fingerprints("# R\n\nNo findings register.\n") == []


def test_findings_with_fingerprints_handles_oversized_line_number_in_collision():
    huge_line = "9" * 4305
    report = (
        "# SAST Report\n\n"
        "## 3. Findings Register\n"
        "| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |\n"
        "|----|---------|----------|-----|-------|-------------|----------|---------|\n"
        f"| F1 | First sink | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/db.py:{huge_line}` | Confirmed |\n"
        "| F2 | Second sink | High | CWE-89 | A03:2021 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/db.py:10` | Confirmed |\n"
    )
    results = findings_with_fingerprints(report)
    assert len(results) == 2
    assert results[0]["fingerprint"] != results[1]["fingerprint"]
