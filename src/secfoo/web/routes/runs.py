from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from secfoo.config import STORE_DIR
from secfoo.report.markdown import render_report_html
from secfoo.runtime.correlation import correlate_project_traffic
from secfoo.storage.repository import RunRepository
from secfoo.web.pagination import PAGE_SIZE, paginate, parse_page
from secfoo.web.run_status import (
    ACTIVE_STATUSES,
    blocked_hint,
    elapsed_seconds,
    run_steps,
)
from secfoo.web.templating import templates

router = APIRouter()


def _store_file(path: str) -> Path:
    """Report and prompt paths come from the local database. A poisoned
    row must not turn the dashboard into an arbitrary file read."""
    resolved = Path(path).expanduser().resolve()
    root = STORE_DIR.resolve()
    if not resolved.is_file() or not resolved.is_relative_to(root):
        raise HTTPException(status_code=404, detail="Report not found")
    return resolved


@router.get("/runs")
def runs_list(request: Request, page: str | None = None):
    with RunRepository() as repo:
        total = repo.count_runs()
        runs_page = paginate(total, page, base_url="/runs")
        runs = repo.list_runs(limit=runs_page.limit, offset=runs_page.offset)
    return templates.TemplateResponse(
        request,
        "runs_list.html",
        {
            "runs": runs,
            "page": runs_page.with_items(runs),
        },
    )


@router.get("/runs/{run_uuid}")
def run_detail(
    request: Request,
    run_uuid: str,
    sources_page: str | None = None,
    entry_points_page: str | None = None,
    unmodeled_page: str | None = None,
    threats_page: str | None = None,
):
    with RunRepository() as repo:
        record = repo.get_run(run_uuid)
        if record is None:
            raise HTTPException(status_code=404, detail="Run not found")
        definition_changed = False
        if record.skill_sha256:
            previous_sha256 = repo.previous_skill_sha256(
                skill_id=record.skill_id, before_started_at=record.started_at, exclude_run_uuid=record.run_uuid,
            )
            definition_changed = previous_sha256 is not None and previous_sha256 != record.skill_sha256
        context_sources = repo.list_context_sources(run_uuid)

    report_html = ""
    raw_report = ""
    report_file = None
    if record.report_path:
        try:
            report_file = _store_file(record.report_path)
        except HTTPException:
            report_file = None
    if report_file is not None:
        raw_report = report_file.read_text(encoding="utf-8", errors="replace")
        if raw_report.strip():
            report_html = render_report_html(raw_report)

    tm_correlation = None
    if record.skill_id == "threat-modeling":
        with RunRepository() as repo:
            tm_correlation = correlate_project_traffic(
                repo, record.project_id, report_markdown=raw_report or None, run_uuid=record.run_uuid
            )

    base_url = f"/runs/{run_uuid}"
    active_params = {
        key: str(parsed)
        for key, raw in (
            ("sources_page", sources_page),
            ("entry_points_page", entry_points_page),
            ("unmodeled_page", unmodeled_page),
            ("threats_page", threats_page),
        )
        if (parsed := parse_page(raw)) > 1
    }

    context_sources_reached = sum(1 for cs in context_sources if cs.reached)
    context_sources_page = paginate(
        len(context_sources),
        sources_page,
        base_url=base_url,
        query_params=active_params,
        param="sources_page",
        anchor="context-sources",
    )
    context_sources_page = context_sources_page.with_items(
        context_sources[context_sources_page.offset : context_sources_page.offset + context_sources_page.limit]
    )

    live_entry_points = tm_correlation.live_entry_points if tm_correlation else []
    unmodeled_routes = tm_correlation.unmodeled_routes if tm_correlation else []
    prioritized_threats = tm_correlation.prioritized_threats if tm_correlation else []

    ep_page = paginate(
        len(live_entry_points),
        entry_points_page,
        base_url=base_url,
        query_params=active_params,
        param="entry_points_page",
        anchor="live-entry-points",
    )
    ep_page = ep_page.with_items(live_entry_points[ep_page.offset : ep_page.offset + ep_page.limit])

    um_page = paginate(
        len(unmodeled_routes),
        unmodeled_page,
        base_url=base_url,
        query_params=active_params,
        param="unmodeled_page",
        anchor="unmodeled-routes",
    )
    um_page = um_page.with_items(unmodeled_routes[um_page.offset : um_page.offset + um_page.limit])

    th_page = paginate(
        len(prioritized_threats),
        threats_page,
        base_url=base_url,
        query_params=active_params,
        param="threats_page",
        anchor="prioritized-threats",
    )
    th_page = th_page.with_items(prioritized_threats[th_page.offset : th_page.offset + th_page.limit])

    from secfoo.web.app import mermaid_bundle_available

    return templates.TemplateResponse(
        request,
        "run_detail.html",
        {
            "run": record,
            "steps": run_steps(record),
            "blocked": blocked_hint(record),
            "elapsed": elapsed_seconds(record),
            "is_active": record.status in ACTIVE_STATUSES,
            "report_html": report_html,
            "definition_changed": definition_changed,
            "mermaid_available": mermaid_bundle_available(),
            "context_sources": context_sources,
            "context_sources_reached": context_sources_reached,
            "context_sources_page": context_sources_page,
            "tm_correlation": tm_correlation,
            "entry_points_page": ep_page,
            "unmodeled_page": um_page,
            "threats_page": th_page,
            "matched_routes_limit": PAGE_SIZE,
        },
    )


@router.get("/runs/{run_uuid}/report.md")
def run_report_download(run_uuid: str):
    with RunRepository() as repo:
        record = repo.get_run(run_uuid)
    if record is None or not record.report_path:
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(_store_file(record.report_path), media_type="text/markdown", filename=f"{run_uuid}.md")


@router.get("/runs/{run_uuid}/status.json")
def run_status_json(run_uuid: str):
    """Polled by static/js/live-run.js while a run is in flight, so the run
    page can tick its step list without reloading the whole report view."""
    with RunRepository() as repo:
        record = repo.get_run(run_uuid)
    if record is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return JSONResponse(
        {
            "status": record.status,
            "active": record.status in ACTIVE_STATUSES,
            "elapsed_seconds": elapsed_seconds(record),
            "steps": [{"label": s.label, "state": s.state, "detail": s.detail} for s in run_steps(record)],
        }
    )


@router.get("/runs/{run_uuid}/prompt.md")
def run_prompt_download(run_uuid: str):
    """The exact prompt the agent was given -- part of the run receipt, so a
    reviewer can see what was asked, not just what came back."""
    with RunRepository() as repo:
        record = repo.get_run(run_uuid)
    if record is None or not record.prompt_path:
        raise HTTPException(status_code=404, detail="Prompt not found")
    return FileResponse(_store_file(record.prompt_path), media_type="text/markdown", filename=f"{run_uuid}-prompt.md")
