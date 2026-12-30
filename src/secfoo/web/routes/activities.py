"""Per-activity dashboard pages (Security Architecture, SAST, SCA, Secret
Scanning, ...).

One generic route rather than a template per activity: every activity has
the same shape of question -- which projects have been scanned with it, how
recently, and what did it find -- so the page is driven entirely by the
skill definition and its runs. Adding a new definitions/*.md gets a working
page for free.

Security Architecture Review and Threat Modeling additionally get an
extended dashboard (coverage, exceptions/dispositions, heatmaps, gate
decisions or STRIDE coverage, ...) rendered as an included partial -- see
architecture_dashboard.py and threat_modeling_dashboard.py for why these
are special-cased rather than generic.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from secfoo.report.architecture import (
    count_trust_boundaries,
    extract_design_verdict,
    extract_mermaid_diagram,
    split_design_verdict,
)
from secfoo.report.generic import normalize_generic_severity
from secfoo.report.markdown import render_report_html
from secfoo.skills.loader import SkillLoadError, load_skill
from secfoo.storage.repository import RunRepository
from secfoo.web import architecture_dashboard as arch_dashboard
from secfoo.web import (
    finding_filters,
    generic_dashboard,
    pagination,
    sast_dashboard,
    sca_dashboard,
    secret_scanning_dashboard,
)
from secfoo.web import responsible_ai_dashboard as rai_dashboard
from secfoo.web import threat_modeling_dashboard as tm_dashboard
from secfoo.web.templating import severity_rows, templates

router = APIRouter()


# Design verdicts show only the newest reviews; By project shows up to one page.
# Stat cards above them still count every project.
RECENT_VERDICTS_LIMIT = 5
BY_PROJECT_RECENT_LIMIT = pagination.PAGE_SIZE

_GATE_MIX_COLORS = {
    "approve": "var(--color-success)",
    "conditions": "var(--color-warning)",
    "reject": "var(--color-error)",
}

# Matches severity_badge_class()'s color mapping in templating.py (high ->
# badge--error, medium -> badge--warning, low -> badge--teal) so the SCA
# severity donut uses the same colors as every other severity display in
# the app, not a second palette invented for this one panel.
_SCA_SEVERITY_COLORS = {
    "high": "var(--color-error)",
    "medium": "var(--color-warning)",
    "low": "var(--color-teal-500)",
}

_SAST_CVSS_COLORS = {
    "critical": "var(--color-error)",
    "high": "var(--color-error)",
    "medium": "var(--color-warning)",
    "low": "var(--color-teal-500)",
    "none": "var(--color-gray-400)",
}


def _attach_architecture_signals(projects: list[dict]) -> bool:
    """Extracts diagram/verdict/boundary-count from each project's latest
    successful report, mutating the rollup dicts in place. Not gated on
    skill_id -- extraction is a no-op (None/0) for reports that don't carry
    these, so this works for any activity without hardcoding which ones,
    and automatically picks up new diagram-bearing skills.

    Returns whether at least one project has a diagram, so the template
    can skip the whole diagrams section when there's nothing to show.
    """
    any_diagram = False
    for project in projects:
        project["diagram_source"] = None
        project["design_verdict"] = None
        project["boundary_count"] = 0
        report_path = project.get("latest_success_report_path")
        if not report_path or not Path(report_path).is_file():
            continue
        text = Path(report_path).read_text(encoding="utf-8", errors="replace")
        project["diagram_source"] = extract_mermaid_diagram(text)
        project["design_verdict"] = extract_design_verdict(text)
        if project["design_verdict"]:
            # Agents write the verdict as a full sentence; badges show only
            # the short label and the rest is displayed as wrapping text.
            project["verdict_label"], project["verdict_reason"] = split_design_verdict(project["design_verdict"])
        project["boundary_count"] = count_trust_boundaries(text)
        if project["diagram_source"]:
            any_diagram = True
    return any_diagram


def _donut_gradient(counts: dict[str, int], color_map: dict[str, str]) -> str:
    """A `conic-gradient()` value for the .donut component: color stops
    proportional to each count. Falls back to a flat gray ring when
    there's no data yet, rather than an empty/broken gradient.
    """
    total = sum(counts.values())
    if total == 0:
        return "var(--color-gray-200) 0% 100%"
    segments = []
    cursor = 0.0
    for key, color in color_map.items():
        value = counts.get(key, 0)
        if value == 0:
            continue
        start, end = cursor, cursor + (value / total * 100)
        segments.append(f"{color} {start:.1f}% {end:.1f}%")
        cursor = end
    return ", ".join(segments)


# Keyed by built-in skill_id (#92): custom skills declaring `output: sast`
# (etc.) route to the generic dashboard instead so they never display the
# built-in SAST/SCA/secret skill's data.
_SPECIALIZED_DASHBOARDS: dict[str, tuple[str, object]] = {
    arch_dashboard.SKILL_ID: ("dash", arch_dashboard.build),
    tm_dashboard.SKILL_ID: ("tm_dash", tm_dashboard.build),
    sca_dashboard.SKILL_ID: ("sca_dash", sca_dashboard.build),
    sast_dashboard.SKILL_ID: ("sast_dash", sast_dashboard.build),
    secret_scanning_dashboard.SKILL_ID: ("secret_dash", secret_scanning_dashboard.build),
}
_NON_GENERIC_OUTPUTS = frozenset(
    {*_SPECIALIZED_DASHBOARDS, rai_dashboard.SKILL_ID, "third-party-risk-assessment"}
)


def _generic_finding_filters_active(filters: dict[str, object]) -> bool:
    return any(v not in (None, "") for v in filters.values())


@router.get("/activities/{skill_id}")
def activity_detail(
    request: Request,
    skill_id: str,
    diagram_project: int | None = None,
    diagram_page: str | None = None,
    ccm_page: str | None = None,
    stride_project: int | None = None,
    status: str = "open",
    severity: str | None = None,
    verdict: str | None = None,
    project_id: str | None = None,
    q: str | None = None,
    projects_page: str | None = None,
    tm_stride_page: str | None = None,
    tm_rework_page: str | None = None,
):
    try:
        skill = load_skill(skill_id)
    except SkillLoadError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    built: dict[str, object] = {
        "dash": None,
        "tm_dash": None,
        "sca_dash": None,
        "sast_dash": None,
        "secret_dash": None,
        "rai_dash": None,
        "generic_dash": None,
    }
    with RunRepository() as repo:
        projects = repo.activity_summary_by_project(skill_id)
        severity_totals = repo.activity_severity_totals(skill_id)
        spec = _SPECIALIZED_DASHBOARDS.get(skill_id)
        if spec is not None:
            ctx_key, builder = spec
            built[ctx_key] = builder(repo)
        elif skill_id == rai_dashboard.SKILL_ID:
            rai_dash = rai_dashboard.build(repo)
            # A report written before the #131 contract has no structured
            # dimensions. Keep the generic cards in that case rather than showing
            # an empty program dashboard in place of useful run statistics.
            built["rai_dash"] = rai_dash if rai_dash.systems else None
        elif skill_id not in _NON_GENERIC_OUTPUTS:
            built["generic_dash"] = generic_dashboard.build(repo, skill_id)

    dash = built["dash"]
    tm_dash = built["tm_dash"]
    sca_dash = built["sca_dash"]
    sast_dash = built["sast_dash"]
    secret_dash = built["secret_dash"]
    rai_dash = built["rai_dash"]
    generic_dash = built["generic_dash"]

    diagrams_available = _attach_architecture_signals(projects)
    verdict_count = sum(1 for p in projects if p.get("design_verdict"))
    recent_verdicts = sorted(
        (p for p in projects if p.get("design_verdict")),
        key=lambda p: p.get("latest_success_at") or "",
        reverse=True,
    )[:RECENT_VERDICTS_LIMIT]

    # A gallery rendering every project's diagram at once doesn't scale
    # past a couple of projects -- instead show one at a time, picked via
    # a `?diagram_project=` query param (a plain GET <select>, same pattern
    # as the Assessments list filters), defaulting to the first project
    # that actually has a diagram.
    diagram_projects = [p for p in projects if p.get("diagram_source")]
    selected_diagram_project = next(
        (p for p in diagram_projects if p["project_id"] == diagram_project), None
    ) or (diagram_projects[0] if diagram_projects else None)
    diagram_page_obj = pagination.paginate(
        len(diagram_projects),
        diagram_page,
        base_url=f"/activities/{skill_id}",
        query_params=request.query_params.multi_items(),
        param="diagram_page",
        anchor="architecture-diagram",
    )
    diagram_page_items = list(
        diagram_projects[diagram_page_obj.offset : diagram_page_obj.offset + diagram_page_obj.limit]
    )
    if selected_diagram_project and all(
        p["project_id"] != selected_diagram_project["project_id"] for p in diagram_page_items
    ):
        if len(diagram_page_items) >= diagram_page_obj.limit:
            diagram_page_items = diagram_page_items[: diagram_page_obj.limit - 1]
        diagram_page_items.insert(0, selected_diagram_project)
    diagram_page_obj = diagram_page_obj.with_items(diagram_page_items)

    # Deferred import: secfoo.web.app imports this module's router, so a
    # top-level import here would be circular.
    from secfoo.web.app import mermaid_bundle_available

    context = {
        "skill": skill,
        "projects": projects,
        "severity": severity_totals,
        "severity_rows": severity_rows(
            severity_totals.critical,
            severity_totals.high,
            severity_totals.medium,
            severity_totals.low,
            severity_totals.info,
        ),
        "run_count": sum(p["run_count"] for p in projects),
        "diagrams_available": diagrams_available,
        "recent_verdicts": recent_verdicts,
        # Architecture shows the newest 10 projects with View all (the full
        # table is /activities/{skill_id}/projects). Every other activity
        # pages the full list in place below at PAGE_SIZE rows. Review state
        # (stale / boundary changed) is still resolved for every project.
        "by_project_rows": projects[:BY_PROJECT_RECENT_LIMIT] if dash is not None else projects,
        "by_project_total": len(projects),
        "by_project_page": None,
        "review_states": {p["project_id"]: p for p in dash.stale_projects} if dash else None,
        "verdict_count": verdict_count,
        "diagram_projects": diagram_projects,
        "diagram_page": diagram_page_obj,
        "selected_diagram_project": selected_diagram_project,
        "mermaid_available": mermaid_bundle_available(),
        "dash": dash,
        "tm_dash": tm_dash,
        "sca_dash": sca_dash,
        "sast_dash": sast_dash,
        "secret_dash": secret_dash,
        "rai_dash": rai_dash,
        "generic_dash": generic_dash,
    }
    if dash is not None:
        context["gate_mix_gradient"] = _donut_gradient(dash.gate_mix, _GATE_MIX_COLORS)
        context["past_due_sla_days"] = arch_dashboard.PAST_DUE_SLA_DAYS
        ccm_page_obj = pagination.paginate(
            len(dash.ccm_rows),
            ccm_page,
            base_url=f"/activities/{skill_id}",
            query_params=request.query_params.multi_items(),
            param="ccm_page",
            anchor="ccm-domains",
        )
        context["ccm_page"] = ccm_page_obj.with_items(
            dash.ccm_rows[ccm_page_obj.offset : ccm_page_obj.offset + ccm_page_obj.limit]
        )
    if tm_dash is not None:
        context["past_due_sla_days"] = tm_dashboard.PAST_DUE_SLA_DAYS
        # One project's STRIDE matrix at a time. The portfolio total above
        # it still sums every project.
        context["selected_stride_project"] = next(
            (p for p in tm_dash.stride_by_project if p["project_id"] == stride_project),
            None,
        ) or (tm_dash.stride_by_project[0] if tm_dash.stride_by_project else None)
        context.update(
            tm_dashboard.paginate_dashboard(
                tm_dash,
                base_url=f"/activities/{skill_id}",
                query_params=request.query_params.multi_items(),
                page_values={"tm_stride_page": tm_stride_page, "tm_rework_page": tm_rework_page},
                stride_project=(context["selected_stride_project"] or {}).get("project_id"),
            )
        )
    if sca_dash is not None:
        context["sca_severity_gradient"] = _donut_gradient(sca_dash.severity_counts, _SCA_SEVERITY_COLORS)
    if sast_dash is not None:
        context["sast_cvss_gradient"] = _donut_gradient(sast_dash.cvss_band_counts, _SAST_CVSS_COLORS)
    if secret_dash is not None:
        context["secret_severity_gradient"] = _donut_gradient(secret_dash.severity_counts, _SCA_SEVERITY_COLORS)
    if dash is None:
        # Shared "By project" table on every activity page: 10 rows per page
        # with the common pager, keeping every other widget's query params
        # and returning to the table via #by-project (#389, #398, #400).
        by_project_page = pagination.paginate(
            len(projects),
            projects_page,
            base_url=f"/activities/{skill_id}",
            query_params=request.query_params.multi_items(),
            param="projects_page",
            anchor="by-project",
        )
        by_project_rows = projects[by_project_page.offset : by_project_page.offset + by_project_page.limit]
        context["by_project_rows"] = by_project_rows
        context["by_project_page"] = by_project_page.with_items(by_project_rows)
    if rai_dash is not None:
        # The program dashboard partial is shared with the dimensions page;
        # every table in it is paged with the shared 10-row pager (#400).
        context.update(
            rai_dashboard.paginate_dashboard(
                rai_dash,
                base_url=f"/activities/{skill_id}",
                query_params=request.query_params.multi_items(),
                page_values=request.query_params,
            )
        )
    if generic_dash is not None:
        selected_status = "closed" if status == "closed" else "open"
        selected_project_id = finding_filters.parse_project_id(project_id)
        selected_severity = normalize_generic_severity(severity) if severity else ""
        selected_verdict = (verdict or "").strip()
        search = (q or "").strip()
        filter_kwargs: dict[str, object] = {
            "skill_id": skill_id,
            "project_id": selected_project_id,
            "severity": selected_severity or None,
            "verdict": selected_verdict or None,
            "search": search or None,
        }
        # The register is filtered and paged in SQL: LIMIT/OFFSET plus a
        # count, instead of loading up to 5,000 findings and slicing in
        # Python (#400).
        with RunRepository() as repo:
            open_total = repo.count_generic_findings(status="open", **filter_kwargs)
            closed_total = repo.count_generic_findings(status="closed", **filter_kwargs)
            findings_total = closed_total if selected_status == "closed" else open_total
            findings_page = pagination.paginate(
                findings_total,
                request.query_params.get("findings_page"),
                base_url=f"/activities/{skill_id}",
                query_params=request.query_params.multi_items(),
                param="findings_page",
                anchor="findings",
            )
            findings = repo.list_generic_findings(
                status=selected_status,
                limit=findings_page.limit,
                offset=findings_page.offset,
                **filter_kwargs,
            )
        findings_page = findings_page.with_items(findings)

        warnings_page = pagination.paginate(
            len(generic_dash.contract_warnings),
            request.query_params.get("warnings_page"),
            base_url=f"/activities/{skill_id}",
            query_params=request.query_params.multi_items(),
            param="warnings_page",
            anchor="contract-warnings",
        )
        warning_rows = generic_dash.contract_warnings[
            warnings_page.offset : warnings_page.offset + warnings_page.limit
        ]
        warnings_page = warnings_page.with_items(warning_rows)

        ratings_page = pagination.paginate(
            len(generic_dash.rating_distribution),
            request.query_params.get("ratings_page"),
            base_url=f"/activities/{skill_id}",
            query_params=request.query_params.multi_items(),
            param="ratings_page",
            anchor="ratings",
        )
        rating_rows = generic_dash.rating_distribution[
            ratings_page.offset : ratings_page.offset + ratings_page.limit
        ]
        ratings_page = ratings_page.with_items(rating_rows)

        generic_filters = {
            "project_id": selected_project_id,
            "severity": selected_severity,
            "verdict": selected_verdict,
            "q": search,
        }
        context.update(
            {
                "generic_severity_gradient": _donut_gradient(
                    generic_dash.severity_counts, generic_dash.severity_color_map
                ),
                "generic_selected_status": selected_status,
                "generic_selected_project_id": selected_project_id,
                "generic_selected_severity": selected_severity,
                "generic_selected_verdict": selected_verdict,
                "generic_search": search,
                "generic_open_count": open_total,
                "generic_closed_count": closed_total,
                "generic_findings": findings,
                "generic_findings_page": findings_page,
                "generic_contract_warnings": warning_rows,
                "generic_warnings_page": warnings_page,
                "generic_rating_rows": rating_rows,
                "generic_ratings_page": ratings_page,
                "generic_open_query": finding_filters.query_string(status="open", **generic_filters),
                "generic_closed_query": finding_filters.query_string(status="closed", **generic_filters),
                "generic_filters_active": _generic_finding_filters_active(generic_filters),
            }
        )

    return templates.TemplateResponse(request, "activities/detail.html", context)


@router.get("/activities/responsible-ai-compliance/dimensions")
def responsible_ai_dimensions(request: Request):
    """Full dimension view: every finding grouped by the skill's seven
    dimensions, with the per-system stakes and framework mapping beside it.
    """
    with RunRepository() as repo:
        dash = rai_dashboard.build(repo)
    context: dict[str, object] = {"dash": dash, "skill_id": rai_dashboard.SKILL_ID}
    context.update(
        rai_dashboard.paginate_dashboard(
            dash,
            base_url=f"/activities/{rai_dashboard.SKILL_ID}/dimensions",
            query_params=request.query_params.multi_items(),
            page_values=request.query_params,
        )
    )
    return templates.TemplateResponse(
        request,
        "activities/responsible_ai_dimensions.html",
        context,
    )


@router.get("/activities/security-architecture-review/standards")
def architecture_standards(request: Request, page: str | None = None):
    """Paginated most-deviated-standards ranking (10 per page). The
    dashboard card shows only the top five."""
    with RunRepository() as repo:
        dash = arch_dashboard.build(repo)
    page_obj = pagination.paginate(
        len(dash.standards),
        page,
        base_url="/activities/security-architecture-review/standards",
    )
    page_obj = page_obj.with_items(
        dash.standards[page_obj.offset : page_obj.offset + page_obj.limit]
    )
    return templates.TemplateResponse(
        request,
        "activities/architecture_standards.html",
        {
            "standards": page_obj.items,
            "standards_total": dash.standards_total,
            "standards_max": dash.standards[0][1] if dash.standards else 1,
            "page": page_obj,
        },
    )


@router.get("/activities/security-architecture-review/root-causes")
def architecture_root_causes(request: Request, page: str | None = None):
    """Paginated recurring root causes (10 per page)."""
    with RunRepository() as repo:
        dash = arch_dashboard.build(repo)
    page_obj = pagination.paginate(
        len(dash.root_causes),
        page,
        base_url="/activities/security-architecture-review/root-causes",
    )
    page_obj = page_obj.with_items(
        dash.root_causes[page_obj.offset : page_obj.offset + page_obj.limit]
    )
    return templates.TemplateResponse(
        request,
        "activities/architecture_root_causes.html",
        {
            "root_causes": page_obj.items,
            "root_causes_max": dash.root_causes[0][1] if dash.root_causes else 1,
            "page": page_obj,
        },
    )


@router.get("/activities/security-architecture-review/uncovered-domains")
def architecture_uncovered_domains(request: Request, page: str | None = None):
    """Paginated uncovered CCM domains (10 per page)."""
    with RunRepository() as repo:
        dash = arch_dashboard.build(repo)
    page_obj = pagination.paginate(
        len(dash.uncovered_ccm_domains),
        page,
        base_url="/activities/security-architecture-review/uncovered-domains",
    )
    page_obj = page_obj.with_items(
        dash.uncovered_ccm_domains[page_obj.offset : page_obj.offset + page_obj.limit]
    )
    return templates.TemplateResponse(
        request,
        "activities/architecture_uncovered_domains.html",
        {
            "domains": page_obj.items,
            "page": page_obj,
        },
    )


@router.get("/activities/{skill_id}/projects")
def activity_projects(request: Request, skill_id: str, page: str | None = None):
    """Full paginated By-project table for any activity (10 per page)."""
    try:
        skill = load_skill(skill_id)
    except SkillLoadError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    with RunRepository() as repo:
        projects = repo.activity_summary_by_project(skill_id)
        review_states = (
            {p["project_id"]: p for p in arch_dashboard.build(repo).stale_projects}
            if skill_id == arch_dashboard.SKILL_ID
            else None
        )
    _attach_architecture_signals(projects)
    page_obj = pagination.paginate(
        len(projects),
        page,
        base_url=f"/activities/{skill_id}/projects",
    )
    page_obj = page_obj.with_items(projects[page_obj.offset : page_obj.offset + page_obj.limit])
    return templates.TemplateResponse(
        request,
        "activities/projects.html",
        {
            "skill": skill,
            "projects": page_obj.items,
            "page": page_obj,
            "review_states": review_states,
            "has_verdict_projects": any(p.get("design_verdict") for p in projects),
        },
    )


@router.get("/activities/threat-modeling/patterns")
def threat_modeling_patterns(request: Request, page: str | None = None):
    """Every recurring threat archetype, paginated. The dashboard shows the top ten."""
    with RunRepository() as repo:
        patterns = tm_dashboard.build(repo).recurring_patterns
    page_obj = pagination.paginate(
        len(patterns),
        page,
        base_url="/activities/threat-modeling/patterns",
        query_params=request.query_params.multi_items(),
    )
    rows = patterns[page_obj.offset : page_obj.offset + page_obj.limit]
    return templates.TemplateResponse(
        request,
        "activities/threat_modeling_patterns.html",
        {
            "rows": rows,
            "page": page_obj.with_items(rows),
            "top_count": patterns[0][1] if patterns else 0,
        },
    )


@router.get("/activities/threat-modeling/gaps")
def threat_modeling_gaps(request: Request, page: str | None = None, project_id: str | None = None):
    """Every unmitigated (Gap) threat, production-seen first, with an optional
    project filter. The dashboard shows the top ten."""
    with RunRepository() as repo:
        dash = tm_dashboard.build(repo)
    selected_project_id = finding_filters.parse_project_id(project_id)
    gaps = [
        t
        for t in dash.gap_threats
        if selected_project_id is None or t["project_id"] == selected_project_id
    ]
    projects = sorted(
        {(t["project_id"], t["project_display_name"]) for t in dash.gap_threats},
        key=lambda pair: pair[1],
    )
    page_obj = pagination.paginate(
        len(gaps),
        page,
        base_url="/activities/threat-modeling/gaps",
        query_params=request.query_params.multi_items(),
        anchor="gaps",
    )
    rows = gaps[page_obj.offset : page_obj.offset + page_obj.limit]
    return templates.TemplateResponse(
        request,
        "activities/threat_modeling_gaps.html",
        {
            "rows": rows,
            "page": page_obj.with_items(rows),
            "projects": projects,
            "selected_project_id": selected_project_id,
        },
    )


@router.get("/activities/threat-modeling/post-build")
def threat_modeling_post_build(request: Request, page: str | None = None):
    """Every threat recorded with `secfoo miss`, paginated. The dashboard
    card shows only the newest handful."""
    with RunRepository() as repo:
        total = repo.post_build_findings_count()
        page_obj = pagination.paginate(
            total,
            page,
            base_url="/activities/threat-modeling/post-build",
            query_params=request.query_params.multi_items(),
        )
        findings = repo.list_post_build_findings(limit=page_obj.limit, offset=page_obj.offset)
    return templates.TemplateResponse(
        request,
        "activities/threat_modeling_post_build.html",
        {"findings": findings, "page": page_obj.with_items(findings)},
    )


@router.get("/activities/threat-modeling/accepted")
def threat_modeling_accepted(request: Request, page: str | None = None):
    """Every accepted threat, newest first and paginated. The dashboard card
    shows only the newest handful."""
    with RunRepository() as repo:
        threats = tm_dashboard.build(repo).accepted_threats
    page_obj = pagination.paginate(
        len(threats),
        page,
        base_url="/activities/threat-modeling/accepted",
        query_params=request.query_params.multi_items(),
    )
    rows = threats[page_obj.offset : page_obj.offset + page_obj.limit]
    return templates.TemplateResponse(
        request,
        "activities/threat_modeling_accepted.html",
        {"threats": rows, "page": page_obj.with_items(rows)},
    )


@router.get("/activities/threat-modeling/assumptions")
def threat_modeling_assumptions(request: Request, page: str | None = None):
    """Every falsified assumption from the latest model of each project,
    paginated. The dashboard card shows only the newest handful."""
    with RunRepository() as repo:
        assumptions = tm_dashboard.build(repo).falsified_assumptions
    page_obj = pagination.paginate(
        len(assumptions),
        page,
        base_url="/activities/threat-modeling/assumptions",
        query_params=request.query_params.multi_items(),
    )
    rows = assumptions[page_obj.offset : page_obj.offset + page_obj.limit]
    return templates.TemplateResponse(
        request,
        "activities/threat_modeling_assumptions.html",
        {"assumptions": rows, "page": page_obj.with_items(rows)},
    )


@router.get("/activities/sast/findings")
def sast_findings_list(
    request: Request,
    status: str = "open",
    q: str | None = None,
    project_id: str | None = None,
    severity: str | None = None,
    found_from: str | None = None,
    found_to: str | None = None,
    page: str | None = None,
):
    """The full, filterable SAST findings register -- the program
    dashboard itself only ever shows a short "Top findings" preview (see
    sast_dashboard.html); this is where "View all findings" lands, with a
    project filter the dashboard preview deliberately doesn't have (it's
    already cross-project by design). Also filterable by severity and by
    the day a finding was first found (first_seen_at); the Open/Closed tab
    counts reflect every filter except the status itself, so a tab's count
    is what clicking it shows.
    """
    project_id = finding_filters.parse_project_id(project_id)
    selected_severity = finding_filters.normalize_severity(severity)
    start = finding_filters.parse_day(found_from)
    end = finding_filters.parse_day(found_to)
    filters = {
        "project_id": project_id,
        "q": q or "",
        "severity": selected_severity,
        "found_from": start.isoformat() if start else "",
        "found_to": end.isoformat() if end else "",
    }
    common_query = {
        "project_id": project_id,
        "search": q or None,
        "severity": selected_severity or None,
        "found_from": filters["found_from"] or None,
        "found_to": filters["found_to"] or None,
    }

    with RunRepository() as repo:
        projects = repo.activity_summary_by_project(sast_dashboard.SKILL_ID)
        open_count = repo.count_sast_findings(status="open", **common_query)
        closed_count = repo.count_sast_findings(status="closed", **common_query)
        if status == "open":
            total = open_count
        elif status == "closed":
            total = closed_count
        else:
            total = repo.count_sast_findings(status=status, **common_query)
        page_obj = pagination.paginate(
            total,
            page,
            base_url="/activities/sast/findings",
            query_params={"status": status, **filters},
        )
        findings = repo.list_sast_findings(
            status=status,
            limit=page_obj.limit,
            offset=page_obj.offset,
            **common_query,
        )
        page_obj = page_obj.with_items(findings)
        baseline_map = repo.baseline_map(project_id=project_id)

    return templates.TemplateResponse(
        request,
        "activities/sast_findings_list.html",
        {
            "projects": projects,
            "findings": findings,
            "page": page_obj,
            "baseline_map": baseline_map,
            "selected_status": status,
            "selected_project_id": project_id,
            "search": q or "",
            "open_count": open_count,
            "closed_count": closed_count,
            "severity_options": finding_filters.SEVERITY_OPTIONS,
            "selected_severity": selected_severity,
            "found_from": filters["found_from"],
            "found_to": filters["found_to"],
            "open_query": finding_filters.query_string(status="open", **filters),
            "closed_query": finding_filters.query_string(status="closed", **filters),
            "filters_active": any(v for v in filters.values()),
        },
    )


@router.get("/activities/sast/findings/{fingerprint}")
def sast_finding_detail(request: Request, fingerprint: str):
    with RunRepository() as repo:
        findings = repo.list_sast_findings()
        finding = next((f for f in findings if f.fingerprint == fingerprint), None)
        baseline_entry = (
            repo.baseline_map(project_id=finding.project_id).get((finding.project_id, finding.fingerprint))
            if finding is not None
            else None
        )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    return templates.TemplateResponse(
        request,
        "activities/sast_finding_detail.html",
        {"finding": finding, "baseline_entry": baseline_entry},
    )


@router.post("/activities/sast/findings/{fingerprint}/review")
def sast_finding_review(
    fingerprint: str,
    finding_id: int = Form(...),
    review_status: str = Form(...),
    note: str = Form(""),
    reviewer: str = Form(""),
):
    """Reviewer sign-off: Confirm, False positive, Accept risk (needs a
    reason), or "clear" to put the finding back to awaiting review."""
    with RunRepository() as repo:
        finding = next((f for f in repo.list_sast_findings() if f.id == finding_id), None)
        if finding is None or finding.fingerprint != fingerprint:
            raise HTTPException(status_code=404, detail="Finding not found")
        try:
            repo.review_sast_finding(
                finding_id,
                review_status=None if review_status == "clear" else review_status,
                note=note,
                reviewed_by=reviewer,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(url=f"/activities/sast/findings/{fingerprint}", status_code=303)


@router.get("/activities/{skill_id}/vulnerabilities")
def sca_vulnerabilities_list(
    request: Request,
    skill_id: str,
    project_id: str | None = None,
    severity: str | None = None,
    page: str | None = None,
):
    """The full SCA vulnerability register, filterable by project -- what
    the program dashboard's "Top vulnerabilities" preview links out to.
    Filtering happens post-aggregation, over sca_dashboard.build()'s
    already-deduplicated cross-project rows (checking each vulnerability's
    own affected_projects), not by re-querying per project -- a
    vulnerability affecting several projects should only ever appear once
    even when a project filter narrows which rows qualify.
    """
    if skill_id != sca_dashboard.SKILL_ID:
        raise HTTPException(status_code=404, detail="Not found")
    project_id = finding_filters.parse_project_id(project_id)

    with RunRepository() as repo:
        projects = repo.activity_summary_by_project(sca_dashboard.SKILL_ID)
        dash = sca_dashboard.build(repo)

    vulnerabilities = dash.vulnerabilities
    if project_id is not None:
        vulnerabilities = [
            v for v in vulnerabilities if any(p["project_id"] == project_id for p in v.affected_projects)
        ]
    selected_severity = finding_filters.normalize_severity(severity)
    vulnerabilities = [v for v in vulnerabilities if finding_filters.matches_severity(v.severity, selected_severity)]

    query_params: dict[str, object] = {}
    if project_id is not None:
        query_params["project_id"] = project_id
    if selected_severity:
        query_params["severity"] = selected_severity
    page_obj = pagination.paginate(
        len(vulnerabilities),
        page,
        base_url=f"/activities/{skill_id}/vulnerabilities",
        query_params=query_params,
    )
    page_vulnerabilities = vulnerabilities[page_obj.offset : page_obj.offset + page_obj.limit]
    page_obj = page_obj.with_items(page_vulnerabilities)

    return templates.TemplateResponse(
        request,
        "activities/sca_vulnerabilities_list.html",
        {
            "skill_id": skill_id,
            "projects": projects,
            "vulnerabilities": page_vulnerabilities,
            "page": page_obj,
            "selected_project_id": project_id,
            "severity_options": finding_filters.SEVERITY_OPTIONS,
            "selected_severity": selected_severity,
            "filters_active": bool(project_id is not None or selected_severity),
        },
    )


@router.get("/activities/{skill_id}/vulnerabilities/{key}")
def sca_vulnerability_detail(
    request: Request,
    skill_id: str,
    key: str,
    projects_page: str | None = None,
    runtime_page: str | None = None,
):
    if skill_id != sca_dashboard.SKILL_ID:
        raise HTTPException(status_code=404, detail="Not found")

    with RunRepository() as repo:
        dash = sca_dashboard.build(repo)

    vulnerability = dash.vulnerabilities_by_key.get(key)
    if vulnerability is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    base_url = f"/activities/{skill_id}/vulnerabilities/{key}"
    query_params = request.query_params.multi_items()
    affected = vulnerability.affected_projects

    runtime_projects_page = pagination.paginate(
        len(affected),
        runtime_page,
        base_url=base_url,
        query_params=query_params,
        param="runtime_page",
        anchor="runtime-evidence",
    )
    runtime_projects_page = runtime_projects_page.with_items(
        affected[runtime_projects_page.offset : runtime_projects_page.offset + runtime_projects_page.limit]
    )

    affected_projects_page = pagination.paginate(
        len(affected),
        projects_page,
        base_url=base_url,
        query_params=query_params,
        param="projects_page",
        anchor="affected-applications",
    )
    affected_projects_page = affected_projects_page.with_items(
        affected[affected_projects_page.offset : affected_projects_page.offset + affected_projects_page.limit]
    )

    return templates.TemplateResponse(
        request,
        "activities/sca_vulnerability_detail.html",
        {
            "skill_id": skill_id,
            "vulnerability": vulnerability,
            "runtime_projects_page": runtime_projects_page,
            "affected_projects_page": affected_projects_page,
            "evidence_limit": pagination.PAGE_SIZE,
        },
    )


@router.get("/activities/secret-scanning/findings")
def secret_scanning_findings_list(
    request: Request,
    project_id: str | None = None,
    severity: str | None = None,
    page: str | None = None,
):
    """The full secret findings register, filterable by project -- what
    the program dashboard's "Top findings" preview links out to, same
    pattern as SAST's and SCA's findings-list pages.
    """
    project_id = finding_filters.parse_project_id(project_id)
    with RunRepository() as repo:
        projects = repo.activity_summary_by_project(secret_scanning_dashboard.SKILL_ID)
        dash = secret_scanning_dashboard.build(repo)

    findings = dash.findings
    if project_id is not None:
        findings = [f for f in findings if f.project_id == project_id]
    selected_severity = finding_filters.normalize_severity(severity)
    findings = [f for f in findings if finding_filters.matches_severity(f.severity, selected_severity)]

    query_params: dict[str, object] = {}
    if project_id is not None:
        query_params["project_id"] = project_id
    if selected_severity:
        query_params["severity"] = selected_severity
    page_obj = pagination.paginate(
        len(findings),
        page,
        base_url="/activities/secret-scanning/findings",
        query_params=query_params,
    )
    page_findings = findings[page_obj.offset : page_obj.offset + page_obj.limit]
    page_obj = page_obj.with_items(page_findings)

    return templates.TemplateResponse(
        request,
        "activities/secret_scanning_findings_list.html",
        {
            "projects": projects,
            "findings": page_findings,
            "page": page_obj,
            "selected_project_id": project_id,
            "severity_options": finding_filters.SEVERITY_OPTIONS,
            "selected_severity": selected_severity,
            "filters_active": bool(project_id is not None or selected_severity),
        },
    )


@router.get("/activities/secret-scanning/findings/{key}")
def secret_scanning_finding_detail(request: Request, key: str):
    with RunRepository() as repo:
        dash = secret_scanning_dashboard.build(repo)

    finding = dash.findings_by_key.get(key)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    return templates.TemplateResponse(
        request, "activities/secret_scanning_finding_detail.html", {"finding": finding}
    )


@router.get("/activities/{skill_id}/findings/{finding_id}")
def generic_finding_detail(request: Request, skill_id: str, finding_id: str):
    """Detail view for a single finding stored in `generic_findings` (#92)."""
    try:
        skill = load_skill(skill_id)
    except SkillLoadError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    with RunRepository() as repo:
        finding = repo.get_generic_finding(skill_id, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    _, _, badge_class = generic_dashboard.style_for_severity(finding.severity)
    return templates.TemplateResponse(
        request,
        "activities/generic_finding_detail.html",
        {
            "skill": skill,
            "finding": finding,
            "severity_badge_class": badge_class,
            "body_html": render_report_html(finding.body),
        },
    )
