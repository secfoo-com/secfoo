"""Extracts structured findings from any report following the generic OUTPUT_CONTRACT.

Used by generic/custom skills (and built-ins without a dedicated contract like
`prompt-review` or `deployment-readiness`) to drive `generic_findings` lifecycle
and the dynamic activity dashboard (#92).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from secfoo.report.markdown import (
    MalformedReportError,
    detail_blocks,
    example_finding_ids,
    parse_report,
    prose_source,
)
from secfoo.report.markdown import section as _extract_section
from secfoo.report.severity import extract_overall_risk_rating

_REGISTER_5COL_RE = re.compile(
    r"^\|\s*`?(?P<id>[A-Za-z]+\d+)`?\s*\|(?P<title>[^|]*)\|(?P<severity>[^|]*)\|"
    r"(?P<cwe>[^|]*)\|(?P<verdict>[^|]*)\|\s*$",
    re.MULTILINE,
)

# Tolerates reports that omit the CWE column: | ID | Finding | Severity | Verdict |
_REGISTER_4COL_RE = re.compile(
    r"^\|\s*`?(?P<id>[A-Za-z]+\d+)`?\s*\|(?P<title>[^|]*)\|(?P<severity>[^|]*)\|(?P<verdict>[^|]*)\|\s*$",
    re.MULTILINE,
)

_DETAIL_HEADING_RE = re.compile(
    r"^###\s*\[(?P<severity>[^\]]+)\]\s*(?:(?P<id>[A-Za-z]+\d+)\s*:\s*)?(?P<title>.+?)\s*$",
    re.MULTILINE,
)

_VERDICT_FIELD_RE = re.compile(r"\*\*Verdict:\*\*\s*([^\n]+)", re.IGNORECASE)
_CWE_FIELD_RE = re.compile(r"\*\*CWE:\*\*\s*([^\n]+)", re.IGNORECASE)
_NO_FINDINGS_RE = re.compile(r"\bno findings\b|\bnone found\b|\bno issues\b", re.IGNORECASE)

CANONICAL_SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class GenericExtraction:
    findings: list[dict[str, str]]
    overall_rating: str | None
    contract_valid: bool


def normalize_generic_severity(value: str | None) -> str:
    """Normalize canonical severities while keeping custom words intact."""
    cleaned = (value or "").strip().strip("`*").strip().lower()
    if not cleaned:
        return "unknown"
    if cleaned == "informational":
        return "info"
    return cleaned


def _clean_cell(value: str | None) -> str:
    return (value or "").strip().strip("`").strip()


def _normalize_cwe(cwe: str | None) -> str:
    cleaned = _clean_cell(cwe)
    if not cleaned or cleaned.lower() in {"unverified", "none", "n/a", "-"}:
        return ""
    return cleaned.upper()


def _normalize_verdict(verdict: str | None) -> str:
    cleaned = _clean_cell(verdict)
    if not cleaned:
        return ""
    # Strip trailing parenthetical precondition note: "Conditional (if ...)" -> "Conditional"
    head = cleaned.split("(", 1)[0].strip()
    return head or cleaned


def fingerprint_for_generic_finding(
    skill_id: str,
    *,
    title: str,
    cwe: str = "",
    ref: str = "",
    occurrence: int = 0,
) -> str:
    """Stable identity for one generic finding across runs of the same skill."""
    norm_title = re.sub(r"\s+", " ", (title or "").strip().lower())
    norm_cwe = _normalize_cwe(cwe)
    key_part = norm_title or ref.strip().lower()
    raw = f"generic\0{skill_id}\0{norm_cwe}\0{key_part}\0{occurrence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _extract_register_rows(report_markdown: str) -> list[dict[str, str]]:
    reg_section = prose_source(_extract_section(report_markdown, "Findings Register"))
    if not reg_section.strip():
        return []
    rows: list[dict[str, str]] = []
    for match in _REGISTER_5COL_RE.finditer(reg_section):
        d = {k: _clean_cell(v) for k, v in match.groupdict().items()}
        rows.append(d)
    if rows:
        return rows
    for match in _REGISTER_4COL_RE.finditer(reg_section):
        d = {k: _clean_cell(v) for k, v in match.groupdict().items()}
        d["cwe"] = ""
        rows.append(d)
    return rows


def extract_generic_report(report_markdown: str, *, skill_id: str) -> GenericExtraction:
    """Parse any OUTPUT_CONTRACT-shaped report into structured findings + rating."""
    if not (report_markdown or "").strip():
        return GenericExtraction(findings=[], overall_rating=None, contract_valid=False)
    try:
        parsed = parse_report(report_markdown)
        overall_rating = extract_overall_risk_rating(parsed)
    except MalformedReportError:
        return GenericExtraction(findings=[], overall_rating=None, contract_valid=False)

    excluded_ids = example_finding_ids(parsed)
    register_rows = [r for r in _extract_register_rows(parsed) if r["id"] not in excluded_ids]
    blocks = detail_blocks(parsed)

    blocks_by_id: dict[str, tuple[str, str, str]] = {}
    blocks_by_order: list[tuple[str, str, str, str]] = []
    for heading_text, body in blocks:
        m = _DETAIL_HEADING_RE.match(heading_text)
        if not m:
            continue
        fid = (m.group("id") or "").strip()
        sev = normalize_generic_severity(m.group("severity"))
        title = (m.group("title") or "").strip()
        body_clean = body.strip()
        if fid and fid in excluded_ids:
            continue
        if fid and fid not in blocks_by_id:
            blocks_by_id[fid] = (sev, title, body_clean)
        blocks_by_order.append((fid, sev, title, body_clean))

    raw_items: list[dict[str, str]] = []
    if register_rows:
        for row in register_rows:
            fid = row["id"]
            b_sev, b_title, b_body = blocks_by_id.get(fid, ("", "", ""))
            severity = normalize_generic_severity(row.get("severity") or b_sev)
            title = row.get("title") or b_title or fid
            cwe = _normalize_cwe(row.get("cwe"))
            if not cwe and b_body:
                cm = _CWE_FIELD_RE.search(b_body)
                if cm:
                    cwe = _normalize_cwe(cm.group(1))
            verdict = _normalize_verdict(row.get("verdict"))
            if not verdict and b_body:
                vm = _VERDICT_FIELD_RE.search(b_body)
                if vm:
                    verdict = _normalize_verdict(vm.group(1))
            body_text = b_body or f"**Severity:** {severity}\n**Verdict:** {verdict or 'Reported'}"
            raw_items.append(
                {
                    "id": fid,
                    "title": title,
                    "severity": severity,
                    "cwe": cwe,
                    "verdict": verdict,
                    "body": body_text,
                }
            )
    elif blocks_by_order:
        for idx, (fid, sev, title, body_clean) in enumerate(blocks_by_order, start=1):
            ref = fid or f"F{idx}"
            cm = _CWE_FIELD_RE.search(body_clean)
            vm = _VERDICT_FIELD_RE.search(body_clean)
            raw_items.append(
                {
                    "id": ref,
                    "title": title or ref,
                    "severity": sev,
                    "cwe": _normalize_cwe(cm.group(1)) if cm else "",
                    "verdict": _normalize_verdict(vm.group(1)) if vm else "",
                    "body": body_clean,
                }
            )

    seen_counts: dict[tuple[str, str], int] = {}
    findings: list[dict[str, str]] = []
    for item in raw_items:
        dedupe_key = (item["cwe"], item["title"].strip().lower())
        occ = seen_counts.get(dedupe_key, 0)
        seen_counts[dedupe_key] = occ + 1
        fp = fingerprint_for_generic_finding(
            skill_id,
            title=item["title"],
            cwe=item["cwe"],
            ref=item["id"],
            occurrence=occ,
        )
        findings.append({**item, "fingerprint": fp})

    has_findings_section = bool(_extract_section(parsed, "Findings").strip() or _extract_section(parsed, "Findings Register").strip())
    explicit_empty = bool(_NO_FINDINGS_RE.search(prose_source(parsed)))
    contract_valid = bool(findings) or (overall_rating is not None and (has_findings_section or explicit_empty))
    return GenericExtraction(findings=findings, overall_rating=overall_rating, contract_valid=contract_valid)
