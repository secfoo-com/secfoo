"""Computes the Threat Modeling activity page's extended dashboard:
coverage, models needing rework, a per-project STRIDE x asset-class
coverage matrix, threat disposition (including tested-vs-untested
mitigations), recorded risk acceptances, recurring threat archetypes,
model-depth mix, and post-build misses.

Same ground rules as architecture_dashboard.py: no persistent per-threat
lifecycle and no separate system registry were introduced. Everything here
is derived fresh from report text each request, from run history, and from
the post_build_findings / threat_acceptances tables (the two things
genuinely un-derivable from a report -- a model can't know what it missed,
and a report's own "Accepted" disposition carries no named human owner).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone

from secfoo.report.architecture import (
    extract_falsified_assumptions,
    extract_model_depth,
    extract_threat_register_rows,
)
from secfoo.runtime.correlation import correlate_project_traffic
from secfoo.storage.repository import RunRepository
from secfoo.web.dashboard_common import (
    append_boundary_changed_projects,
    percentile,
    read_report,
)
from secfoo.web.pagination import PAGE_SIZE, Page, paginate

SKILL_ID = "threat-modeling"

# Query-parameter names and anchors for the in-place pagers on the
# threat-modeling dashboard (#398). Distinct names keep them independent of
# each other and of the shared `projects_page` on the activity page.
_TM_PAGE_PARAMS: dict[str, tuple[str, str]] = {
    "rework": ("tm_rework_page", "tm-rework"),
    "stride": ("tm_stride_page", "tm-stride"),
}

# The post-build, falsified-assumption, and accepted-threat cards show
# only the newest handful. The rest live on their own pages. The
# accepted-threat preview is shorter because each row is a full table
# row, and the whole list made that card too tall.
LIST_PREVIEW_LIMIT = 8
ACCEPTED_PREVIEW_LIMIT = 5

# A Gap-disposition threat is "past due" once its most recent model is
# older than this -- the same coarse, run-level proxy used for the
# Security Architecture dashboard's "past due" tile, for the same reason
# (no per-threat due date exists).
PAST_DUE_SLA_DAYS = 30

# A project is "stale" if its most recent successful model predates this.
STALE_DAYS = 365

# How far back "threats found post-build" counts as a recent trend signal,
# vs. the all-time total.
POST_BUILD_TREND_WINDOW_DAYS = 90

ASSET_CLASSES = ["External Entity", "Process", "Data Store", "Data Flow", "Model/Agent"]
STRIDE_LETTERS = ["S", "T", "R", "I", "D", "E"]

_read = read_report


def _empty_stride_counts() -> dict[tuple[str, str], int]:
    return {(asset_class, letter): 0 for asset_class in ASSET_CLASSES for letter in STRIDE_LETTERS}


def _stride_matrix_from_counts(counts: dict[tuple[str, str], int]) -> list[dict]:
    return [
        {
            "asset_class": asset_class,
            "cells": {letter: counts[(asset_class, letter)] for letter in STRIDE_LETTERS},
            "total": sum(counts[(asset_class, letter)] for letter in STRIDE_LETTERS),
        }
        for asset_class in ASSET_CLASSES
    ]


@dataclass
class ThreatModelingDashboard:
    coverage_reviewed: int = 0
    coverage_in_scope: int = 0
    coverage_pct: float = 0.0
    open_threats_past_due: int = 0
    mitigated_untested: int = 0
    median_threats_per_model: float | None = None
    stride_aggregate: list[dict] = field(default_factory=list)
    stride_by_project: list[dict] = field(default_factory=list)
    disposition: dict[str, int] = field(default_factory=dict)
    disposition_total: int = 0
    accepted_threats: list[dict] = field(default_factory=list)
    accepted_preview: list[dict] = field(default_factory=list)
    needs_rework: list[dict] = field(default_factory=list)
    recurring_patterns: list[tuple[str, int]] = field(default_factory=list)
    model_depth_mix: dict[str, int] = field(default_factory=dict)
    post_build_count_total: int = 0
    post_build_count_recent: int = 0
    post_build_recent: list = field(default_factory=list)
    falsified_assumptions: list[dict] = field(default_factory=list)
    falsified_preview: list[dict] = field(default_factory=list)
    gap_threats: list[dict] = field(default_factory=list)
    # Stored reports that could not be parsed (shown as a warning: not a clean scan).
    unparsable_reports: list[str] = field(default_factory=list)


def build(repo: RunRepository) -> ThreatModelingDashboard:
    dash = ThreatModelingDashboard()

    reviewed, in_scope = repo.architecture_coverage(SKILL_ID)
    dash.coverage_reviewed, dash.coverage_in_scope = reviewed, in_scope
    dash.coverage_pct = round(reviewed / in_scope * 100, 1) if in_scope else 0.0

    projects = repo.activity_summary_by_project(SKILL_ID)
    now = datetime.now(timezone.utc)

    mitigated_tested = 0
    mitigated_untested = 0
    open_not_past_due = 0
    past_due = 0
    accepted_total = 0
    transferred_total = 0
    accepted_threats: list[dict] = []
    depth_counter: Counter[str] = Counter()
    threats_per_model: list[float] = []
    falsified: list[str] = []
    stride_by_project: list[dict] = []
    aggregate_stride_counts = _empty_stride_counts()

    for project in projects:
        text = _read(project.get("latest_success_report_path"), errors=dash.unparsable_reports)
        if not text:
            continue

        rows = extract_threat_register_rows(text)
        threats_per_model.append(len(rows))

        is_past_due_age = False
        # The run the report above came from: a later failed run is not a review.
        reviewed_at = project.get("latest_success_at")
        if reviewed_at:
            try:
                reviewed_dt = datetime.fromisoformat(reviewed_at)
            except ValueError:
                reviewed_dt = None
            if reviewed_dt is not None:
                if reviewed_dt.tzinfo is None:
                    reviewed_dt = reviewed_dt.replace(tzinfo=timezone.utc)
                is_past_due_age = (now - reviewed_dt).days > PAST_DUE_SLA_DAYS

        depth = extract_model_depth(text)
        if depth:
            depth_counter[depth] += 1

        for assumption in extract_falsified_assumptions(text):
            falsified.append(
                {
                    "project_id": project["project_id"],
                    "project": project["project_display_name"],
                    "assumption": assumption,
                }
            )

        # Both a per-project matrix (a blank cell is a real gap on that
        # specific system) and a running portfolio total (the same cell,
        # summed across every project -- a fast glance at overall volume,
        # at the cost of not saying which project it came from).
        project_stride_counts = _empty_stride_counts()

        for row in rows:
            asset_class = row["asset_class"]
            if asset_class in ASSET_CLASSES:
                for letter in row["stride"].upper():
                    if letter in STRIDE_LETTERS:
                        project_stride_counts[(asset_class, letter)] += 1
                        aggregate_stride_counts[(asset_class, letter)] += 1

            disposition = row["disposition"].strip().lower()
            test_reference = row["test_reference"].strip().lower()

            if disposition == "mitigated":
                if test_reference in ("", "none", "n/a"):
                    mitigated_untested += 1
                else:
                    mitigated_tested += 1
            elif disposition == "gap":
                if is_past_due_age:
                    past_due += 1
                else:
                    open_not_past_due += 1
            elif disposition == "accepted":
                accepted_total += 1
                accepted_threats.append(
                    {
                        "project_id": project["project_id"],
                        "project": project["project_display_name"],
                        "threat_ref": row["id"],
                        "threat": row["threat"],
                        # No per-threat acceptance time exists on the report.
                        # The model's own start is the closest "when".
                        "modeled_at": reviewed_at,
                    }
                )
            elif disposition == "transferred":
                transferred_total += 1

        stride_by_project.append(
            {
                "project_id": project["project_id"],
                "project_display_name": project["project_display_name"],
                "matrix": _stride_matrix_from_counts(project_stride_counts),
                "threat_count": len(rows),
            }
        )

    dash.open_threats_past_due = past_due
    dash.mitigated_untested = mitigated_untested
    dash.median_threats_per_model = percentile(threats_per_model, 50) if threats_per_model else None

    dash.disposition = {
        "mitigated_tested": mitigated_tested,
        "mitigated_untested": mitigated_untested,
        "accepted": accepted_total,
        "transferred": transferred_total,
        "open": open_not_past_due,
        "past_due": past_due,
    }
    dash.disposition_total = sum(dash.disposition.values())
    dash.stride_aggregate = _stride_matrix_from_counts(aggregate_stride_counts)
    dash.stride_by_project = stride_by_project

    # One table, not two: the report's own "Accepted" disposition carries
    # no named human owner, and `secfoo accept` is how that owner actually
    # gets recorded -- match the two by (project, threat ID) so each row
    # shows either a real owner or a plain "not recorded" gap to close,
    # instead of two disjoint lists a reader has to cross-reference by eye.
    # No silent 200-row cap: count first, then load every active acceptance
    # so a portfolio with more sign-offs is never truncated (#398).
    active_acceptance_count = repo.count_threat_acceptances(status="active")
    recorded = repo.list_threat_acceptances(status="active", limit=active_acceptance_count)
    recorded_by_key = {(r.project_id, r.threat_ref): r for r in recorded}
    matched_keys: set[tuple[int, str]] = set()

    merged_accepted: list[dict] = []
    for entry in accepted_threats:
        key = (entry["project_id"], entry["threat_ref"])
        record = recorded_by_key.get(key)
        if record:
            matched_keys.add(key)
        merged_accepted.append(
            {
                "project_id": entry["project_id"],
                "project": entry["project"],
                "threat_ref": entry["threat_ref"],
                "threat": entry["threat"],
                "accepted_by": record.accepted_by if record else None,
                # A recorded sign-off has a real time. Otherwise fall back
                # to when the model marked the threat Accepted.
                "accepted_at": record.created_at if record else entry.get("modeled_at"),
            }
        )
    # A recorded acceptance whose threat no longer shows up as "Accepted" in
    # the latest report (older run, or the model's next pass changed its
    # mind) is still a real human decision -- keep it visible rather than
    # silently dropping it once the report text moves on.
    for record in recorded:
        key = (record.project_id, record.threat_ref)
        if key in matched_keys:
            continue
        merged_accepted.append(
            {
                "project_id": record.project_id,
                "project": record.project_display_name,
                "threat_ref": record.threat_ref,
                "threat": record.title,
                "accepted_by": record.accepted_by,
                "accepted_at": record.created_at,
            }
        )
    merged_accepted.sort(key=lambda entry: entry.get("accepted_at") or "", reverse=True)
    dash.accepted_threats = merged_accepted
    dash.accepted_preview = merged_accepted[:ACCEPTED_PREVIEW_LIMIT]

    dash.model_depth_mix = {
        "full": depth_counter.get("Full", 0),
        "feature_level": depth_counter.get("Feature-level", 0),
        "lightweight": depth_counter.get("Lightweight", 0),
    }
    dash.falsified_assumptions = falsified
    dash.falsified_preview = falsified[:LIST_PREVIEW_LIMIT]

    # Recurring archetypes are aggregated across ALL successful runs, not
    # just the latest per project -- a pattern recurring over a project's
    # own history is exactly as platform-relevant as one recurring across
    # different projects.
    archetype_counter: Counter[str] = Counter()
    for run in repo.list_runs(skill_id=SKILL_ID, status="success", limit=500):
        text = _read(run.report_path, errors=dash.unparsable_reports)
        if not text:
            continue
        for row in extract_threat_register_rows(text):
            if row["archetype"]:
                archetype_counter[row["archetype"]] += 1
    dash.recurring_patterns = archetype_counter.most_common()

    dash.post_build_count_total = repo.post_build_findings_count()
    dash.post_build_count_recent = repo.post_build_findings_count(since_days=POST_BUILD_TREND_WINDOW_DAYS)
    dash.post_build_recent = repo.list_post_build_findings(limit=LIST_PREVIEW_LIMIT)

    needs_rework = repo.unreviewed_and_stale_projects(SKILL_ID, stale_days=STALE_DAYS)
    append_boundary_changed_projects(repo, SKILL_ID, projects, needs_rework)

    # No criticality field exists (no separate system registry -- same
    # product decision as the Security Architecture dashboard), so total
    # findings is the best available proxy for "sort by business
    # criticality": a project with more open severity is more likely to
    # matter more, even though it isn't a true criticality ranking.
    findings_by_project = {
        p["project_id"]: p["critical_count"] + p["high_count"] + p["medium_count"] + p["low_count"]
        for p in projects
    }
    needs_rework.sort(key=lambda r: -findings_by_project.get(r["project_id"], 0))
    dash.needs_rework = needs_rework

    # Correlate Gap threats across latest models with live boundary traffic (#70):
    # live internet-facing / production-hit Gaps sort strictly ahead of unvisited Gaps.
    gap_threats: list[dict] = []
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    for project in projects:
        text = _read(project.get("latest_success_report_path"), errors=dash.unparsable_reports)
        if not text:
            continue
        corr = correlate_project_traffic(repo, project["project_id"], report_markdown=text)
        for item in corr.prioritized_threats:
            if str(item.get("disposition", "")).strip().lower() != "gap":
                continue
            gap_threats.append(
                {
                    **item,
                    "project_id": project["project_id"],
                    "project_display_name": project["project_display_name"],
                    "run_uuid": project.get("latest_success_run_uuid"),
                }
            )
    gap_threats.sort(
        key=lambda t: (
            1 if t.get("seen_in_production") else 0,
            severity_rank.get(str(t.get("severity", "")).strip().lower(), -1),
        ),
        reverse=True,
    )
    dash.gap_threats = gap_threats

    return dash


def paginate_dashboard(
    dash: ThreatModelingDashboard,
    *,
    base_url: str,
    query_params: Iterable[tuple[str, object]] | Mapping[str, object] | None,
    page_values: Mapping[str, str | None] | None = None,
    stride_project: int | None = None,
) -> dict[str, object]:
    """Slice the dashboard's unbounded widgets down to PAGE_SIZE for rendering.

    The builder still computes the whole dashboard -- stat cards, disposition
    totals and the STRIDE portfolio matrix sum across every project -- so the
    numbers stay global while each table and list shows at most ten items
    with an in-place pager or a View all link (#398).
    """
    requested = dict(page_values or {})

    def _page(key: str, total: int) -> Page:
        param, anchor = _TM_PAGE_PARAMS[key]
        return paginate(
            total,
            requested.get(param),
            base_url=base_url,
            query_params=query_params,
            param=param,
            anchor=anchor,
        )

    rework_page = _page("rework", len(dash.needs_rework))
    rework_rows = dash.needs_rework[rework_page.offset : rework_page.offset + rework_page.limit]

    stride_page = _page("stride", len(dash.stride_by_project))
    stride_rows = dash.stride_by_project[stride_page.offset : stride_page.offset + stride_page.limit]
    # Keep the currently selected project in the <select> even when it sits on
    # another page, so the shown matrix and the selector never disagree.
    if stride_project is not None and not any(
        entry["project_id"] == stride_project for entry in stride_rows
    ):
        selected = next(
            (entry for entry in dash.stride_by_project if entry["project_id"] == stride_project),
            None,
        )
        if selected is not None:
            stride_rows = [selected, *stride_rows[:-1]]

    return {
        "tm_rework_page": rework_page.with_items(rework_rows),
        "tm_rework_rows": rework_rows,
        "tm_stride_page": stride_page.with_items(stride_rows),
        "tm_stride_rows": stride_rows,
        "tm_pattern_rows": dash.recurring_patterns[:PAGE_SIZE],
        "tm_patterns_total": len(dash.recurring_patterns),
        "tm_gap_rows": dash.gap_threats[:PAGE_SIZE],
        "tm_gaps_total": len(dash.gap_threats),
    }
