from __future__ import annotations

from fastapi import APIRouter, Request

from secfoo.cost import sum_optional
from secfoo.storage.repository import RunRepository
from secfoo.web.run_status import COST_REPORTING_AGENTS, agent_health, setup_steps
from secfoo.web.templating import ordered_skills, severity_rows, templates
from secfoo.web.top_findings import build_top_findings

router = APIRouter()


@router.get("/")
def overview(request: Request, spend: str = "agent"):
    spend_by = spend if spend in {"agent", "model"} else "agent"
    with RunRepository() as repo:
        projects = repo.list_projects()
        assessments = repo.list_assessments(limit=10)
        severity = repo.severity_totals()
        coverage_raw = repo.skill_coverage()
        third_party_count = repo.count_assessments(assessment_type="third_party")
        responsible_ai_count = repo.count_assessments_with_responsible_ai_risk()
        models_count, tools_count = repo.ai_bom_counts_total()
        top_findings = build_top_findings(repo)
        cost_by_agent = repo.cost_summary(group_by="agent")
        cost_by_model = repo.cost_summary(group_by="model")
        agent_stats = repo.agent_run_stats()
        recent_runs = repo.list_runs(limit=6)
        assessment_count = repo.count_assessments()
        reviewed_count = sum(1 for f in repo.list_sast_findings() if f.review_status)

    # Coverage is "projects that have had this activity run", so the
    # denominator is the project count -- see RunRepository.skill_coverage.
    total_projects = len(projects)
    skill_coverage = [
        {
            "id": skill.id,
            "label": skill.nav_label,
            "covered": coverage_raw.get(skill.id, 0),
            "total": total_projects,
        }
        for skill in ordered_skills()
    ]

    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "projects": projects,
            "assessments": assessments,
            "severity": severity,
            "severity_rows": severity_rows(severity.critical, severity.high, severity.medium, severity.low, severity.info),
            "skill_coverage": skill_coverage,
            "third_party_count": third_party_count,
            "responsible_ai_count": responsible_ai_count,
            "models_count": models_count,
            "tools_count": tools_count,
            "top_findings": top_findings,
            "spend_by": spend_by,
            "cost_by_agent": cost_by_agent,
            "cost_by_model": cost_by_model,
            "cost_reporting_agents": COST_REPORTING_AGENTS,
            "agents": agent_health(agent_stats),
            "recent_runs": recent_runs,
            "setup": setup_steps(
                agents=agent_health(agent_stats),
                assessment_count=assessment_count,
                run_count=sum(stats["runs"] for stats in agent_stats.values()),
                reviewed_count=reviewed_count,
            ),
            "run_count": sum(stats["runs"] for stats in agent_stats.values()),
            # None (rendered "-") until at least one run has a known cost,
            # so runs that predate tracking don't read as free. An agent
            # whose runs are all unpriced has cost_usd=None; skip it rather
            # than adding it, same as the `secfoo cost` Total row.
            "total_cost": sum_optional(row.cost_usd for row in cost_by_agent),
        },
    )
