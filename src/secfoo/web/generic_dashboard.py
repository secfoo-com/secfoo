"""Computes the dynamic activity dashboard for any skill following OUTPUT_CONTRACT (#92).

Powers built-in skills without a specialized pipeline (such as `prompt-review`
and `deployment-readiness`) as well as any custom user skill whose `output`
remains `"generic"`. Reads persisted lifecycle rows from `generic_findings`,
evaluates latest reports for overall risk ratings and contract compliance, and
builds a 20-run trend series.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from secfoo.report.generic import (
    CANONICAL_SEVERITIES,
    extract_generic_report,
    normalize_generic_severity,
)
from secfoo.storage.repository import RunRepository
from secfoo.web.dashboard_common import read_report

GENERIC_TREND_LIMIT = 20

_KNOWN_STYLE: dict[str, tuple[str, str, str]] = {
    "critical": ("var(--color-error)", "u-bg-error", "badge--error"),
    "high": ("var(--color-error)", "u-bg-error", "badge--error"),
    "medium": ("var(--color-warning)", "u-bg-warning", "badge--warning"),
    "low": ("var(--color-teal-500)", "u-bg-teal-500", "badge--neutral"),
    "info": ("var(--color-gray-400)", "u-bg-gray-400", "badge--neutral"),
}

_CUSTOM_STYLE_CYCLE: tuple[tuple[str, str, str], ...] = (
    ("var(--color-warning)", "u-bg-warning", "badge--warning"),
    ("var(--color-teal-500)", "u-bg-teal-500", "badge--neutral"),
    ("var(--color-gray-400)", "u-bg-gray-400", "badge--neutral"),
)

_RATING_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class SeverityBucket:
    key: str
    label: str
    count: int
    color: str
    dot_class: str
    badge_class: str


@dataclass(frozen=True)
class GenericDashboard:
    skill_id: str
    open_count: int
    closed_count: int
    severity_counts: dict[str, int]
    severity_color_map: dict[str, str]
    severity_buckets: list[SeverityBucket]
    severity_filter_options: list[tuple[str, str]]
    verdict_filter_options: list[str]
    rating_distribution: list[dict[str, object]]
    rated_projects: int
    run_trend: list[dict[str, object]]
    contract_warnings: list[dict[str, str]]


def style_for_severity(severity: str, *, custom_index: int = 0) -> tuple[str, str, str]:
    norm = normalize_generic_severity(severity)
    if norm in _KNOWN_STYLE:
        return _KNOWN_STYLE[norm]
    return _CUSTOM_STYLE_CYCLE[custom_index % len(_CUSTOM_STYLE_CYCLE)]


def build(repo: RunRepository, skill_id: str) -> GenericDashboard:
    """Builds the dynamic dashboard state for `skill_id`.

    Severity buckets, open/closed counters and verdict options come from SQL
    aggregates, not from loading every finding: the register itself is
    paged in SQL by the route (#400), so this builder stays the same cost
    whether a skill has ten findings or fifty thousand.
    """
    severity_rows = repo.generic_finding_severity_counts(skill_id)
    open_sev_counter: Counter[str] = Counter()
    all_sev_keys: set[str] = set()
    open_count = 0
    closed_count = 0
    for raw_severity, status, count in severity_rows:
        key = normalize_generic_severity(raw_severity)
        all_sev_keys.add(key)
        if status == "open":
            open_sev_counter[key] += count
            open_count += count
        elif status == "closed":
            closed_count += count

    # Include canonical severities plus any custom/non-standard severity words
    # observed in findings so custom scales get their own distinct buckets.
    extra_keys = sorted(k for k in all_sev_keys if k not in CANONICAL_SEVERITIES)
    ordered_keys = [*CANONICAL_SEVERITIES, *extra_keys]

    severity_counts: dict[str, int] = {}
    severity_color_map: dict[str, str] = {}
    severity_buckets: list[SeverityBucket] = []
    severity_filter_options: list[tuple[str, str]] = []
    custom_idx = 0
    for key in ordered_keys:
        count = open_sev_counter.get(key, 0)
        if key not in CANONICAL_SEVERITIES and key not in all_sev_keys:
            continue
        if key in _KNOWN_STYLE:
            color, dot_cls, badge_cls = _KNOWN_STYLE[key]
        else:
            color, dot_cls, badge_cls = _CUSTOM_STYLE_CYCLE[custom_idx % len(_CUSTOM_STYLE_CYCLE)]
            custom_idx += 1
        label = "Informational" if key == "info" else key.capitalize()
        severity_counts[key] = count
        severity_color_map[key] = color
        if count > 0 or key in CANONICAL_SEVERITIES:
            severity_buckets.append(
                SeverityBucket(
                    key=key,
                    label=label,
                    count=count,
                    color=color,
                    dot_class=dot_cls,
                    badge_class=badge_cls,
                )
            )
        severity_filter_options.append((key, label))

    verdict_filter_options = repo.generic_finding_verdicts(skill_id)

    projects = repo.activity_summary_by_project(skill_id)
    rating_counter: Counter[str] = Counter()
    contract_warnings: list[dict[str, str]] = []
    for project in projects:
        text = read_report(project.get("latest_success_report_path"))
        if not text:
            continue
        extraction = extract_generic_report(text, skill_id=skill_id)
        if not extraction.contract_valid:
            contract_warnings.append(
                {
                    "project": project.get("project_display_name") or "-",
                    "run_uuid": project.get("latest_success_run_uuid") or "",
                }
            )
        if extraction.overall_rating:
            rating_counter[normalize_generic_severity(extraction.overall_rating)] += 1

    rated_projects = sum(rating_counter.values())
    extra_ratings = sorted(r for r in rating_counter if r not in _RATING_ORDER)
    rating_distribution: list[dict[str, object]] = []
    for rating in [*_RATING_ORDER, *extra_ratings]:
        count = rating_counter.get(rating, 0)
        if count == 0:
            continue
        _, _, badge_cls = style_for_severity(rating)
        rating_distribution.append(
            {
                "rating": rating,
                "label": "Informational" if rating == "info" else rating.capitalize(),
                "count": count,
                "pct": round(count / rated_projects * 100) if rated_projects else 0,
                "badge_class": badge_cls,
            }
        )

    recent_runs = repo.list_runs(skill_id=skill_id, limit=GENERIC_TREND_LIMIT)
    trend_points: list[dict[str, object]] = []
    for run in reversed(recent_runs):
        total = run.critical_count + run.high_count + run.medium_count + run.low_count + run.info_count
        if total == 0 and run.status == "success" and run.report_path:
            text = read_report(run.report_path)
            if text:
                total = len(extract_generic_report(text, skill_id=skill_id).findings)
        trend_points.append(
            {
                "run_uuid": run.run_uuid,
                "started_at": run.started_at,
                "status": run.status,
                "total": total,
            }
        )
    max_total = max((int(p["total"]) for p in trend_points), default=0)
    for point in trend_points:
        total = int(point["total"])
        point["bar_pct"] = round(total / max_total * 100) if max_total else 0

    return GenericDashboard(
        skill_id=skill_id,
        open_count=open_count,
        closed_count=closed_count,
        severity_counts=severity_counts,
        severity_color_map=severity_color_map,
        severity_buckets=severity_buckets,
        severity_filter_options=severity_filter_options,
        verdict_filter_options=verdict_filter_options,
        rating_distribution=rating_distribution,
        rated_projects=rated_projects,
        run_trend=trend_points,
        contract_warnings=contract_warnings,
    )
