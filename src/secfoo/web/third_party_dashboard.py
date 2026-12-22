"""Computes the Third-Party page's CCM v4 heatmap: how many of the 17 CSA
Cloud Controls Matrix domains have supporting vendor-provided evidence,
aggregated across every third-party assessment's most recent Third-Party
Risk Assessment run.

Mirrors architecture_dashboard.py's ccm_rows shape exactly (same keys:
code/name/score/hatched) so the identical `.conformance-bar` template
markup renders both dashboards -- "does OUR design conform" and "does
THIS VENDOR's documentation show conformance" are different questions
asked of the same CCM v4 framework, not two different frameworks that
happen to share a name.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from secfoo.report.architecture import (
    CCM_DOMAINS,
    conformance_to_score,
    extract_ccm_conformance,
)
from secfoo.storage.repository import RunRepository
from secfoo.web.dashboard_common import read_report

SKILL_ID = "third-party-risk-assessment"

_read = read_report


@dataclass
class ThirdPartyDashboard:
    ccm_rows: list[dict] = field(default_factory=list)
    uncovered_ccm_domains: list[str] = field(default_factory=list)
    assessed_vendor_count: int = 0
    # Stored reports that could not be parsed (shown as a warning: not a clean scan).
    unparsable_reports: list[str] = field(default_factory=list)


def build(repo: RunRepository) -> ThirdPartyDashboard:
    dash = ThirdPartyDashboard()

    # One query for "newest successful vendor report per assessment" instead
    # of loading every third-party assessment (up to 10,000) and asking for
    # its runs one by one. The CCM heatmap aggregates across all vendors, so
    # this input cannot be paged; the assessments table is paged in SQL by
    # the route (#400).
    report_paths = repo.latest_success_report_paths(assessment_type="third_party", skill_id=SKILL_ID)
    ccm_scores: dict[str, list[float]] = {code: [] for code, _ in CCM_DOMAINS}
    ccm_assessed: dict[str, bool] = {code: False for code, _ in CCM_DOMAINS}

    for report_path in report_paths:
        text = _read(report_path, errors=dash.unparsable_reports)
        if not text:
            continue

        domain_values = extract_ccm_conformance(text)
        if not domain_values:
            continue
        dash.assessed_vendor_count += 1
        for code, value in domain_values.items():
            score = conformance_to_score(value)
            if score is not None:
                ccm_scores[code].append(score)
                ccm_assessed[code] = True

    for code, name in CCM_DOMAINS:
        scores = ccm_scores[code]
        avg = round(sum(scores) / len(scores)) if scores else None
        dash.ccm_rows.append({"code": code, "name": name, "score": avg, "hatched": avg is None})
    dash.uncovered_ccm_domains = [name for code, name in CCM_DOMAINS if not ccm_assessed[code]]

    return dash
