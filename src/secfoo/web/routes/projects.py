from __future__ import annotations

import shutil
import tempfile
import threading
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from secfoo.context_sources import ContextSource
from secfoo.runner import execute_runs
from secfoo.runtime.correlation import correlate_project_traffic
from secfoo.settings import ConfigError, load_config
from secfoo.storage.repository import RunRepository
from secfoo.web import runtime_dashboard
from secfoo.web.pagination import PAGE_SIZE, paginate
from secfoo.web.templating import ordered_skills, templates

router = APIRouter()


@router.get("/projects/{project_id}")
def project_detail(
    request: Request,
    project_id: int,
    tm_rerun: str | None = None,
    runs_page: str | None = None,
    activities_page: str | None = None,
    entry_points_page: str | None = None,
    unmodeled_page: str | None = None,
):
    base_url = f"/projects/{project_id}"
    query_params = request.query_params.multi_items()
    with RunRepository() as repo:
        project = repo.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        runs_total = repo.count_runs(project_id=project_id)
        runs_pager = paginate(
            runs_total,
            runs_page,
            base_url=base_url,
            query_params=query_params,
            param="runs_page",
            page_size=PAGE_SIZE,
            anchor="project-runs",
        )
        runs = repo.list_runs(
            project_id=project_id,
            limit=runs_pager.limit,
            offset=runs_pager.offset,
        )
        coverage = repo.project_activity_coverage(project_id)
        tm_correlation = correlate_project_traffic(repo, project_id)
        runtime_dash = runtime_dashboard.build(repo, project_id)

    # Every known activity, covered or not -- an activity this project has
    # never had run is exactly the gap worth showing.
    all_activities = [
        {"skill": skill, "summary": coverage.get(skill.id)}
        for skill in ordered_skills()
    ]
    activities_pager = paginate(
        len(all_activities),
        activities_page,
        base_url=base_url,
        query_params=query_params,
        param="activities_page",
        page_size=PAGE_SIZE,
        anchor="project-activities",
    )
    activities_pager = activities_pager.with_items(
        all_activities[activities_pager.offset : activities_pager.offset + activities_pager.limit]
    )

    ep_list = tm_correlation.live_entry_points if tm_correlation else []
    entry_points_pager = paginate(
        len(ep_list),
        entry_points_page,
        base_url=base_url,
        query_params=query_params,
        param="entry_points_page",
        page_size=PAGE_SIZE,
        anchor="entry-point-correlation",
    )
    entry_points_pager = entry_points_pager.with_items(
        ep_list[entry_points_pager.offset : entry_points_pager.offset + entry_points_pager.limit]
    )

    unmodeled_list = tm_correlation.unmodeled_routes if tm_correlation else []
    unmodeled_pager = paginate(
        len(unmodeled_list),
        unmodeled_page,
        base_url=base_url,
        query_params=query_params,
        param="unmodeled_page",
        page_size=PAGE_SIZE,
        anchor="unmodeled-routes",
    )
    unmodeled_pager = unmodeled_pager.with_items(
        unmodeled_list[unmodeled_pager.offset : unmodeled_pager.offset + unmodeled_pager.limit]
    )

    return templates.TemplateResponse(
        request,
        "project.html",
        {
            "project": project,
            "runs": runs,
            "runs_pager": runs_pager,
            "activities": activities_pager.items,
            "activities_pager": activities_pager,
            "entry_points_pager": entry_points_pager,
            "unmodeled_pager": unmodeled_pager,
            "tm_correlation": tm_correlation,
            "tm_rerun": tm_rerun,
            "runtime_dash": runtime_dash,
        },
    )


@router.post("/projects/{project_id}/threat-modeling/rerun")
def project_rerun_threat_modeling(project_id: int):
    """Trigger a fresh `threat-modeling` run with observed unmodeled routes as context (#70)."""
    with RunRepository() as repo:
        project = repo.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        corr = correlate_project_traffic(repo, project_id)

    routes = [str(r["route"]) for r in corr.unmodeled_routes]
    if not routes:
        return RedirectResponse(f"/projects/{project_id}", status_code=303)

    try:
        cfg = load_config()
        agent_id = cfg.defaults.agent or "claude"
    except ConfigError:
        agent_id = "claude"

    note_dir = Path(tempfile.mkdtemp(prefix="secfoo-unmodeled-routes-"))
    note_file = note_dir / "unmodeled-routes.md"
    lines = [
        "# Unmodeled live traffic routes (threat-model drift)",
        "",
        "These request routes received live sensor traffic without matching an `En` entry point:",
        *[f"- `{r}`" for r in routes],
        "",
        "Include them in `## 2. Scope & Assets`, map each to a `Bn` boundary, and assess threats in the Threat Register.",
    ]
    note_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _run_and_cleanup() -> None:
        try:
            execute_runs(
                skill_ids=["threat-modeling"],
                target=project.identifier,
                confluence_urls=[],
                context_sources=[
                    ContextSource(raw=str(note_file), kind="file", location=str(note_file.resolve()))
                ],
                agent_id=agent_id,
                project_id=project_id,
            )
        finally:
            shutil.rmtree(note_dir, ignore_errors=True)

    threading.Thread(target=_run_and_cleanup, daemon=True).start()
    return RedirectResponse(f"/projects/{project_id}?tm_rerun=started", status_code=303)


@router.get("/projects/{project_id}/runtime")
def project_runtime(
    request: Request,
    project_id: int,
    sensors_page: str | None = None,
    routes_page: str | None = None,
    packages_page: str | None = None,
    functions_page: str | None = None,
    findings_page: str | None = None,
):
    base_url = f"/projects/{project_id}/runtime"
    query_params = request.query_params.multi_items()
    with RunRepository() as repo:
        dash = runtime_dashboard.build(repo, project_id, packages_limit=1, findings_limit=1)
        if dash is None:
            raise HTTPException(status_code=404, detail="Project not found")
        packages_pager = paginate(
            dash.packages_total,
            packages_page,
            base_url=base_url,
            query_params=query_params,
            param="packages_page",
            page_size=PAGE_SIZE,
            anchor="runtime-packages",
        )
        findings_pager = paginate(
            dash.findings_total,
            findings_page,
            base_url=base_url,
            query_params=query_params,
            param="findings_page",
            page_size=PAGE_SIZE,
            anchor="runtime-findings",
        )
        dash = runtime_dashboard.build(
            repo,
            project_id,
            packages_limit=packages_pager.limit,
            packages_offset=packages_pager.offset,
            findings_limit=findings_pager.limit,
            findings_offset=findings_pager.offset,
        )
    if dash is None:
        raise HTTPException(status_code=404, detail="Project not found")
    sensors_pager = paginate(
        len(dash.sensors),
        sensors_page,
        base_url=base_url,
        query_params=query_params,
        param="sensors_page",
        page_size=PAGE_SIZE,
        anchor="runtime-sensors",
    )
    sensors_pager = sensors_pager.with_items(
        dash.sensors[sensors_pager.offset : sensors_pager.offset + sensors_pager.limit]
    )
    routes_pager = paginate(
        len(dash.routes_seen),
        routes_page,
        base_url=base_url,
        query_params=query_params,
        param="routes_page",
        page_size=PAGE_SIZE,
        anchor="runtime-routes",
    )
    routes_pager = routes_pager.with_items(
        dash.routes_seen[routes_pager.offset : routes_pager.offset + routes_pager.limit]
    )
    functions_pager = paginate(
        len(dash.reached_functions),
        functions_page,
        base_url=base_url,
        query_params=query_params,
        param="functions_page",
        page_size=PAGE_SIZE,
        anchor="runtime-functions",
    )
    functions_pager = functions_pager.with_items(
        dash.reached_functions[functions_pager.offset : functions_pager.offset + functions_pager.limit]
    )
    packages_pager = packages_pager.with_items(dash.newly_loaded_packages)
    findings_pager = findings_pager.with_items(dash.runtime_findings)
    return templates.TemplateResponse(
        request,
        "projects_runtime.html",
        {
            "dash": dash,
            "sensors_pager": sensors_pager,
            "routes_pager": routes_pager,
            "packages_pager": packages_pager,
            "functions_pager": functions_pager,
            "findings_pager": findings_pager,
        },
    )


@router.get("/projects/{project_id}/runtime.json")
def project_runtime_json(project_id: int):
    with RunRepository() as repo:
        dash = runtime_dashboard.build(repo, project_id)
    if dash is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return JSONResponse(dash.as_json())
