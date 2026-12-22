from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Request

from secfoo.cost import sum_optional
from secfoo.storage.models import CostRow
from secfoo.storage.repository import RunRepository
from secfoo.web.pagination import PAGE_SIZE, paginate, parse_page
from secfoo.web.run_status import COST_REPORTING_AGENTS, agent_health, setup_steps
from secfoo.web.templating import ordered_skills, severity_rows, templates
from secfoo.web.top_findings import build_top_findings

router = APIRouter()


def _cap_cost_rows(rows: list[CostRow], limit: int = PAGE_SIZE) -> list[CostRow]:
    if len(rows) <= limit:
        return list(rows)
    head = rows[: limit - 1]
    tail = rows[limit - 1 :]
    in_vals = [r.input_tokens for r in tail if r.input_tokens is not None]
    out_vals = [r.output_tokens for r in tail if r.output_tokens is not None]
    other = CostRow(
        label=f"Other ({len(tail)})",
        runs=sum(r.runs for r in tail),
        input_tokens=sum(in_vals) if in_vals else None,
        output_tokens=sum(out_vals) if out_vals else None,
        cost_usd=sum_optional(r.cost_usd for r in tail),
        unpriced_runs=sum(r.unpriced_runs for r in tail),
        is_other=True,
    )
    return [*head, other]


def _overview_url(params: dict[str, str]) -> str:
    query = urlencode(params)
    return f"/?{query}" if query else "/"


@router.get("/")
def overview(
    request: Request,
    spend: str = "agent",
    coverage_page: str | None = None,
    agents_page: str | None = None,
):
    spend_by = spend if spend in {"agent", "model"} else "agent"
    with RunRepository() as repo:
        projects = repo.list_projects()
        assessments = repo.list_assessments(limit=PAGE_SIZE)
        severity = repo.severity_totals()
        coverage_raw = repo.skill_coverage()
        third_party_count = repo.count_assessments(assessment_type="third_party")
        responsible_ai_count = repo.count_assessments_with_responsible_ai_risk()
        models_count, tools_count = repo.ai_bom_counts_total()
        all_top_findings = build_top_findings(repo, limit=None)
        cost_by_agent_raw = repo.cost_summary(group_by="agent")
        cost_by_model_raw = repo.cost_summary(group_by="model")
        agent_stats = repo.agent_run_stats()
        recent_runs = repo.list_runs(limit=PAGE_SIZE)
        run_count = repo.count_runs()
        assessment_count = repo.count_assessments()
        reviewed_count = sum(1 for f in repo.list_sast_findings() if f.review_status)

    top_findings_total = len(all_top_findings)
    top_findings = all_top_findings[:PAGE_SIZE]
    # Sum before capping so the KPI always reflects every reported run.
    total_cost = sum_optional(row.cost_usd for row in cost_by_agent_raw)
    cost_by_agent = _cap_cost_rows(cost_by_agent_raw)
    cost_by_model = _cap_cost_rows(cost_by_model_raw)

    # Coverage is "projects that have had this activity run", so the
    # denominator is the project count -- see RunRepository.skill_coverage.
    total_projects = len(projects)
    all_skill_coverage = [
        {
            "id": skill.id,
            "label": skill.nav_label,
            "covered": coverage_raw.get(skill.id, 0),
            "total": total_projects,
        }
        for skill in ordered_skills()
    ]
    all_agents = agent_health(agent_stats)

    active_params: dict[str, str] = {}
    if spend_by == "model":
        active_params["spend"] = "model"
    if (cp := parse_page(coverage_page)) > 1:
        active_params["coverage_page"] = str(cp)
    if (ap := parse_page(agents_page)) > 1:
        active_params["agents_page"] = str(ap)

    agent_spend_params = {k: v for k, v in active_params.items() if k != "spend"}
    model_spend_params = {**agent_spend_params, "spend": "model"}

    skill_coverage_page = paginate(
        len(all_skill_coverage),
        coverage_page,
        base_url="/",
        query_params=active_params,
        param="coverage_page",
        anchor="activity-coverage",
    )
    skill_coverage_page = skill_coverage_page.with_items(
        all_skill_coverage[
            skill_coverage_page.offset : skill_coverage_page.offset + skill_coverage_page.limit
        ]
    )

    agents_paged = paginate(
        len(all_agents),
        agents_page,
        base_url="/",
        query_params=active_params,
        param="agents_page",
        anchor="agents",
    )
    agents_paged = agents_paged.with_items(
        all_agents[agents_paged.offset : agents_paged.offset + agents_paged.limit]
    )

    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "projects": projects,
            "assessments": assessments,
            "assessment_count": assessment_count,
            "severity": severity,
            "severity_rows": severity_rows(severity.critical, severity.high, severity.medium, severity.low, severity.info),
            "skill_coverage": skill_coverage_page.items,
            "skill_coverage_page": skill_coverage_page,
            "third_party_count": third_party_count,
            "responsible_ai_count": responsible_ai_count,
            "models_count": models_count,
            "tools_count": tools_count,
            "top_findings": top_findings,
            "top_findings_total": top_findings_total,
            "spend_by": spend_by,
            "spend_agent_url": _overview_url(agent_spend_params),
            "spend_model_url": _overview_url(model_spend_params),
            "cost_by_agent": cost_by_agent,
            "cost_by_model": cost_by_model,
            "cost_reporting_agents": COST_REPORTING_AGENTS,
            "agents": agents_paged.items,
            "agents_page": agents_paged,
            "recent_runs": recent_runs,
            "setup": setup_steps(
                agents=all_agents,
                assessment_count=assessment_count,
                run_count=run_count,
                reviewed_count=reviewed_count,
            ),
            "run_count": run_count,
            # None (rendered "-") until at least one run has a known cost,
            # so runs that predate tracking don't read as free. An agent
            # whose runs are all unpriced has cost_usd=None; skip it rather
            # than adding it, same as the `secfoo cost` Total row.
            "total_cost": total_cost,
        },
    )


@router.get("/top-findings")
def top_findings_list(request: Request, page: str | None = None):
    with RunRepository() as repo:
        all_findings = build_top_findings(repo, limit=None)
    findings_page = paginate(len(all_findings), page, base_url="/top-findings")
    findings_page = findings_page.with_items(
        all_findings[findings_page.offset : findings_page.offset + findings_page.limit]
    )
    return templates.TemplateResponse(
        request,
        "top_findings.html",
        {
            "findings": findings_page.items,
            "page": findings_page,
        },
    )
