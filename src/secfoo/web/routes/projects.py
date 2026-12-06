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
from secfoo.web.templating import ordered_skills, templates

router = APIRouter()


@router.get("/projects/{project_id}")
def project_detail(
    request: Request,
    project_id: int,
    tm_rerun: str | None = None,
    host: str | None = None,
    recipe: str | None = None,
):
    host_filter = (host or "").strip() or None
    recipe_filter = (recipe or "").strip() or None
    with RunRepository() as repo:
        project = repo.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        all_runs = repo.list_runs(project_id=project_id, limit=200)
        runs = (
            repo.list_runs(project_id=project_id, limit=200, host=host_filter, recipe=recipe_filter)
            if (host_filter or recipe_filter)
            else all_runs
        )
        available_hosts = sorted({r.trigger["host"] for r in all_runs if r.trigger and r.trigger.get("host")})
        available_recipes = sorted({r.trigger["recipe"] for r in all_runs if r.trigger and r.trigger.get("recipe")})
        coverage = repo.project_activity_coverage(project_id)
        tm_correlation = correlate_project_traffic(repo, project_id)
        runtime_dash = runtime_dashboard.build(repo, project_id)

    # Every known activity, covered or not -- an activity this project has
    # never had run is exactly the gap worth showing.
    activities = [
        {"skill": skill, "summary": coverage.get(skill.id)}
        for skill in ordered_skills()
    ]

    return templates.TemplateResponse(
        request,
        "project.html",
        {
            "project": project,
            "runs": runs,
            "activities": activities,
            "tm_correlation": tm_correlation,
            "tm_rerun": tm_rerun,
            "runtime_dash": runtime_dash,
            "available_hosts": available_hosts,
            "available_recipes": available_recipes,
            "filter_host": host_filter or "",
            "filter_recipe": recipe_filter or "",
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
def project_runtime(request: Request, project_id: int):
    with RunRepository() as repo:
        dash = runtime_dashboard.build(repo, project_id)
    if dash is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return templates.TemplateResponse(
        request,
        "projects_runtime.html",
        {"dash": dash},
    )


@router.get("/projects/{project_id}/runtime.json")
def project_runtime_json(project_id: int):
    with RunRepository() as repo:
        dash = runtime_dashboard.build(repo, project_id)
    if dash is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return JSONResponse(dash.as_json())
