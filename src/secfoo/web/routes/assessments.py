from __future__ import annotations

import os
import shutil
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse

from secfoo import docext
from secfoo.agents.registry import ADAPTERS, get_adapter
from secfoo.aibom import AIBOMParseError, parse_ai_bom
from secfoo.attachments import infer_attachment_kind
from secfoo.config import attachment_dir
from secfoo.context_run import resolve_run_context
from secfoo.context_sources import ContextSourceError, looks_like_url
from secfoo.report.responsible_ai import AIProfile, ai_bom_diff
from secfoo.runner import _project_display_name, execute_runs
from secfoo.settings import ConfigError, load_config
from secfoo.skills.loader import SkillLoadError, load_all_skills, load_skill
from secfoo.skills.renderer import merge_excludes
from secfoo.storage.repository import RunRepository
from secfoo.targets.resolver import TargetResolutionError, resolve_target
from secfoo.web.pagination import paginate, parse_page
from secfoo.web.run_status import assessment_pipeline
from secfoo.web.templating import (
    SIDEBAR_ACTIVITY_IDS,
    ordered_skills,
    severity_rows,
    templates,
)
from secfoo.web.third_party_dashboard import SKILL_ID as THIRD_PARTY_RISK_SKILL_ID

router = APIRouter()

_ACTIVE_RUN_STATUSES = {"pending", "running"}


def _extracted_text_path(file_path: Path) -> Path:
    return file_path.with_suffix(file_path.suffix + ".extracted.txt")


def _resolved_agent_and_depth() -> tuple[str, str]:
    try:
        defaults = load_config().defaults
        return defaults.agent or "claude", defaults.depth or "quick"
    except ConfigError:
        # A malformed config shouldn't block the auto-trigger -- fall back
        # to the same defaults the CLI itself falls back to.
        return "claude", "quick"


def _run_third_party_risk_assessment(assessment_id: int, project_id: int) -> None:
    """Background-thread target, fired right after a vendor document
    upload to a third-party assessment: builds a fresh temp directory
    containing one .txt file per vendor_doc attachment's already-extracted
    text, then runs the Third-Party Risk Assessment skill against that
    directory as its "target" -- reusing execute_runs' entire existing
    pipeline (agent CLI reading files with its own Read/Grep/Glob tools)
    unmodified, since a vendor-document review has no real codebase of its
    own to point at. `project_id` pins the run to the assessment's real,
    existing project (see runner.execute_runs' `project_id` param) rather
    than a bogus project derived from the temp directory's own path. The
    temp directory is always cleaned up afterward, success or failure.
    """
    with RunRepository() as repo:
        attachments = [
            a for a in repo.list_attachments(assessment_id) if a.attachment_kind == "vendor_doc"
        ]

    tmp_dir = Path(tempfile.mkdtemp(prefix=f"secfoo-vendor-{assessment_id}-"))
    try:
        wrote_any = False
        for attachment in attachments:
            extracted_path = _extracted_text_path(Path(attachment.file_path))
            text = extracted_path.read_text(encoding="utf-8", errors="replace") if extracted_path.exists() else ""
            if not text.strip():
                continue
            out_path = tmp_dir / f"{Path(attachment.original_name).stem}.txt"
            out_path.write_text(f"Source document: {attachment.original_name}\n\n{text}", encoding="utf-8")
            wrote_any = True

        if not wrote_any:
            # Every vendor doc either failed to extract or had no text
            # (e.g. a scanned/image-only PDF) -- nothing to assess yet.
            return

        agent_id, depth = _resolved_agent_and_depth()
        execute_runs(
            skill_ids=[THIRD_PARTY_RISK_SKILL_ID],
            target=str(tmp_dir),
            confluence_urls=[],
            agent_id=agent_id,
            depth=depth,
            assessment_id=assessment_id,
            project_id=project_id,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# One-click presets on the Run Assessment form (static/js/run-form.js ticks
# the matching skill boxes and sets depth). Skills missing from this
# install are dropped rather than breaking the card.
RUN_STARTERS = [
    {"title": "Quick code triage", "skills": ["sast", "secret-scanning"], "depth": "quick",
     "meta": "SAST + secrets · quick"},
    {"title": "Full design review", "skills": ["security-architecture-review", "threat-modeling"],
     "depth": "standard", "meta": "architecture + threat model · standard"},
    {"title": "Dependency check", "skills": ["sca-reachability"], "depth": "quick",
     "meta": "SCA reachability · quick"},
    {"title": "AI system review", "skills": ["prompt-review", "responsible-ai-compliance"], "depth": "standard",
     "meta": "prompts + responsible AI · standard"},
]


def _pipeline_skills(runs) -> list:
    """The five core review activities always, plus any other skill that
    actually ran on this assessment (e.g. responsible-ai-compliance)."""
    ran = {r.skill_id for r in runs}
    return [s for s in ordered_skills() if s.id in SIDEBAR_ACTIVITY_IDS or s.id in ran]


def _run_form_context() -> dict:
    skills = load_all_skills()
    starters = []
    for starter in RUN_STARTERS:
        present = [skill_id for skill_id in starter["skills"] if skill_id in skills]
        if present:
            starters.append({**starter, "skills": present})
    return {
        "starters": starters,
        "skills": [skill for skill in ordered_skills() if skill.id in skills],
        "agent_options": [
            {"id": agent_id, "available": get_adapter(agent_id).is_available()} for agent_id in ADAPTERS
        ],
    }


# Must match the CHECK constraint on assessments.status in schema.sql.
ASSESSMENT_STATUSES = ["ready", "in_progress", "completed", "blocked"]

# (value, label) for the Sort dropdown; "recent" is the original order.
ASSESSMENT_SORTS = [
    ("recent", "Recently updated"),
    ("project", "Project (A–Z)"),
    ("status", "Status"),
    ("findings", "Most severe findings"),
    ("review_oldest", "Oldest review first"),
]
_SORT_KEYS = {
    "project": lambda a: (a.project_display_name or "").lower(),
    "status": lambda a: ASSESSMENT_STATUSES.index(a.status) if a.status in ASSESSMENT_STATUSES else len(ASSESSMENT_STATUSES),
    # Most severe first: compare critical, then high, ... (descending).
    "findings": lambda a: (-a.critical_count, -a.high_count, -a.medium_count, -a.low_count, -a.info_count),
    # The "Reviewed" column shows review_date, falling back to updated_at.
    "review_oldest": lambda a: a.review_date or a.updated_at or "",
}


def _list_query(**params: object) -> str:
    return urlencode({k: v for k, v in params.items() if v not in (None, "")})


@router.get("/assessments")
def assessments_list(
    request: Request,
    type: str | None = None,  # matches the query param name
    status: str | None = None,
    q: str | None = None,
    sort: str | None = None,
    page: str | None = None,
    updated: int | None = None,
    updated_to: str | None = None,
):
    """Sorting for non-recent modes runs in Python over the full matching
    set (sized via count_assessments so rows past 200 are never dropped),
    keeping findings-severity order consistent with the column sorts."""
    selected_sort = sort if sort in _SORT_KEYS else "recent"
    with RunRepository() as repo:
        filtered_total = repo.count_assessments(
            assessment_type=type or None, status=status or None, search=q
        )
        query_params = {
            "type": type or None,
            "status": status or None,
            "q": q or None,
            "sort": selected_sort if selected_sort != "recent" else None,
        }
        assessments_page = paginate(
            filtered_total, page, base_url="/assessments", query_params=query_params
        )
        if selected_sort == "recent":
            assessments = repo.list_assessments(
                assessment_type=type or None,
                status=status or None,
                search=q,
                limit=assessments_page.limit,
                offset=assessments_page.offset,
            )
        else:
            all_matching = repo.list_assessments(
                assessment_type=type or None,
                status=status or None,
                search=q,
                limit=max(filtered_total, 1),
            )
            all_matching.sort(key=_SORT_KEYS[selected_sort])
            assessments = all_matching[
                assessments_page.offset : assessments_page.offset + assessments_page.limit
            ]
        counts = {
            "all": repo.count_assessments(),
            "internal": repo.count_assessments(assessment_type="internal"),
            "third_party": repo.count_assessments(assessment_type="third_party"),
        }
    return templates.TemplateResponse(
        request,
        "assessments/list.html",
        {
            "assessments": assessments,
            "page": assessments_page.with_items(assessments),
            "counts": counts,
            "active_type": type or "all",
            "active_status": status or "",
            "search": q or "",
            "sort_options": ASSESSMENT_SORTS,
            "selected_sort": selected_sort,
            "status_options": ASSESSMENT_STATUSES,
            # Confirmation after a bulk status change (see below).
            "bulk_updated": updated,
            "bulk_updated_to": updated_to if updated_to in ASSESSMENT_STATUSES else None,
        },
    )


@router.post("/assessments/bulk-status")
def assessments_bulk_status(
    ids: list[int] = Form(default_factory=list),
    new_status: str = Form(...),
    type: str = Form(""),  # the list's current filters, to return to the same view
    status: str = Form(""),
    q: str = Form(""),
    sort: str = Form(""),
    page: str = Form(""),
):
    """Set the status of several assessments at once (status only -- bulk
    delete is deliberately not offered). Unknown ids are skipped. Redirects
    back to the list with the same filters; the redirect target is built
    here from those fields, never taken from the request, so it can't be
    pointed elsewhere."""
    if new_status not in ASSESSMENT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Unknown status {new_status!r}")
    changed = 0
    with RunRepository() as repo:
        for assessment_id in dict.fromkeys(ids):  # de-duplicated, order kept
            if repo.get_assessment(assessment_id) is not None:
                repo.update_assessment(assessment_id, status=new_status)
                changed += 1
    page_num = parse_page(page)
    query = _list_query(
        type=type,
        status=status,
        q=q,
        sort=sort,
        page=page_num if page_num > 1 else None,
        updated=changed,
        updated_to=new_status,
    )
    return RedirectResponse(url=f"/assessments?{query}", status_code=303)


@router.get("/assessments/new")
def assessment_new_form(request: Request):
    return templates.TemplateResponse(request, "assessments/new.html", {})


@router.post("/assessments")
def assessments_create(
    project_name: str = Form(...),
    project: str = Form(...),
    assessment_type: str = Form(...),
    status: str = Form("ready"),
    application_id: str = Form(""),
    sar_number: str = Form(""),
    reviewer: str = Form(""),
    review_date: str = Form(""),
    notes: str = Form(""),
):
    try:
        resolved = resolve_target(project)
    except TargetResolutionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with RunRepository() as repo:
        project_id = repo.upsert_project(
            identifier=resolved.display_name,
            display_name=_project_display_name(resolved),
            kind=resolved.kind.value,
        )
        if project_name.strip():
            repo.rename_project(project_id, project_name.strip())
        assessment_id = repo.create_assessment(
            project_id=project_id,
            assessment_type=assessment_type,
            status=status,
            application_id=application_id or None,
            sar_number=sar_number or None,
            reviewer=reviewer or None,
            review_date=review_date or None,
            notes=notes or None,
        )
    # Create → Run is a guided, one-page-at-a-time flow: land on the Run
    # Assessment page next rather than the detail page, so the natural next
    # action is right in front of the user instead of one more click away.
    return RedirectResponse(url=f"/assessments/{assessment_id}/runs/new", status_code=303)


@router.get("/assessments/{assessment_id}")
def assessment_detail(
    request: Request,
    assessment_id: int,
    runs_page: str | None = None,
    files_page: str | None = None,
):
    with RunRepository() as repo:
        assessment = repo.get_assessment(assessment_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        runs_total = repo.count_runs(assessment_id=assessment_id)
        all_runs = repo.list_runs(assessment_id=assessment_id, limit=max(runs_total, 1))
        files_total = repo.count_attachments(assessment_id)

        base_url = f"/assessments/{assessment_id}"
        active_params = {
            key: str(parsed)
            for key, raw in (("runs_page", runs_page), ("files_page", files_page))
            if (parsed := parse_page(raw)) > 1
        }
        runs_paged = paginate(
            runs_total,
            runs_page,
            base_url=base_url,
            query_params=active_params,
            param="runs_page",
            anchor="attached-runs",
        )
        runs_paged = runs_paged.with_items(
            all_runs[runs_paged.offset : runs_paged.offset + runs_paged.limit]
        )
        files_paged = paginate(
            files_total,
            files_page,
            base_url=base_url,
            query_params=active_params,
            param="files_page",
            anchor="attachments",
        )
        attachments_slice = repo.list_attachments(
            assessment_id, limit=files_paged.limit, offset=files_paged.offset
        )
        files_paged = files_paged.with_items(attachments_slice)

        models_count, tools_count = repo.ai_bom_counts(assessment_id)
        ai_bom_items = repo.list_ai_bom_items(assessment_id)
        rai_profile, rai_rating = repo.latest_responsible_ai_profile(assessment_id)

    # Cross-check the declared inventory against the models the newest
    # Responsible AI report says it actually found in code (#131). Both sides
    # stay visible in the template; neither is treated as authoritative.
    ai_bom_check = None
    if ai_bom_items and rai_profile:
        profile = AIProfile(
            models=tuple(rai_profile.get("models") or ()),
            providers=tuple(rai_profile.get("providers") or ()),
            decides=str(rai_profile.get("decides") or ""),
            affected=str(rai_profile.get("affected") or ""),
            stakes_tier=str(rai_profile.get("stakes_tier") or ""),
        )
        ai_bom_check = ai_bom_diff(profile, ai_bom_items)

    running_runs = [r for r in all_runs if r.status in _ACTIVE_RUN_STATUSES]
    has_running_run = bool(running_runs)

    return templates.TemplateResponse(
        request,
        "assessments/detail.html",
        {
            "assessment": assessment,
            "runs": runs_paged.items,
            "runs_page": runs_paged,
            "running_runs": running_runs,
            "attachments": files_paged.items,
            "files_page": files_paged,
            "models_count": models_count,
            "tools_count": tools_count,
            "ai_bom_check": ai_bom_check,
            "rai_profile": rai_profile,
            "rai_rating": rai_rating,
            "has_running_run": has_running_run,
            "pipeline": assessment_pipeline(all_runs, _pipeline_skills(all_runs)),
            "severity_rows": severity_rows(
                assessment.critical_count,
                assessment.high_count,
                assessment.medium_count,
                assessment.low_count,
                assessment.info_count,
            ),
        },
    )


@router.get("/assessments/{assessment_id}/runs/new")
def assessment_run_form(request: Request, assessment_id: int):
    with RunRepository() as repo:
        assessment = repo.get_assessment(assessment_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found")

    return templates.TemplateResponse(
        request,
        "assessments/run.html",
        {"assessment": assessment, **_run_form_context()},
    )


@router.post("/assessments/{assessment_id}/runs")
def assessment_trigger_run(
    assessment_id: int,
    skill: list[str] = Form(...),
    agent: str = Form(...),
    depth: str = Form("quick"),
    confluence: str = Form(""),
    context: str = Form(""),
    exclude: str = Form(""),
):
    """Kicks off a real skill run (the same underlying execute_runs() the
    CLI's `secfoo run` uses) attached to this assessment. Runs happen in a
    background thread so the request returns immediately -- an agent CLI
    invocation can take minutes, and runner.py already creates each run row
    with status='running' before the agent is invoked, so the detail page
    (which auto-refreshes while a run is in flight) reflects progress
    without the browser tab blocking on the HTTP response.
    """
    with RunRepository() as repo:
        assessment = repo.get_assessment(assessment_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        project = repo.get_project(assessment.project_id)

    for skill_id in skill:
        try:
            load_skill(skill_id)
        except SkillLoadError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if agent not in ADAPTERS:
        raise HTTPException(status_code=400, detail=f"Unknown agent {agent!r}. Available: {', '.join(sorted(ADAPTERS))}")
    if depth not in ("quick", "standard"):
        raise HTTPException(status_code=400, detail=f"Unknown depth {depth!r}. Expected 'quick' or 'standard'.")

    try:
        config = load_config()
        config_excludes = config.defaults.exclude
        config_context = config.defaults.context
        config_mcp_servers = config.mcp_servers
    except ConfigError:
        # A malformed config shouldn't block a run from the UI -- the CLI
        # surfaces the error loudly, and exclusions and default context are conveniences.
        config_excludes = []
        config_context = []
        config_mcp_servers = []

    exclude_paths = merge_excludes(config_excludes, exclude.splitlines())

    try:
        scanned_dir = resolve_target(project.identifier).path
    except TargetResolutionError:
        scanned_dir = None

    confluence_values = [line.strip() for line in confluence.splitlines() if line.strip()]
    context_values = [line.strip() for line in context.splitlines() if line.strip()]
    # The dashboard has no cross-site request protection yet (#118), so a
    # page in the user's browser could post this form. Only https URLs are
    # accepted here; local files and folders come from the CLI or from the
    # user's own [defaults].context, never from a form field.
    for value in confluence_values + context_values:
        if not looks_like_url(value):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"{value!r}: the dashboard accepts only https:// URLs as context. "
                    "Add local files or folders with `secfoo run --context` or [defaults].context "
                    "in ~/.secfoo/config.toml."
                ),
            )
    try:
        run_context = resolve_run_context(
            defaults_context=config_context,
            confluence_values=confluence_values,
            context_values=context_values,
            target_dir=scanned_dir,
            mcp_servers=config_mcp_servers,
        )
    except ContextSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    thread = threading.Thread(
        target=execute_runs,
        kwargs={
            "skill_ids": skill,
            "target": project.identifier,
            "confluence_urls": run_context.confluence_urls,
            "context_sources": run_context.sources,
            "mcp_servers": config_mcp_servers,
            "agent_id": agent,
            "depth": depth,
            "assessment_id": assessment_id,
            "exclude_paths": exclude_paths,
        },
        daemon=True,
    )
    thread.start()

    return RedirectResponse(url=f"/assessments/{assessment_id}", status_code=303)


def _copy_bounded(source, dest: Path, limit: int) -> bool:
    """Copy `source` into `dest`, stopping as soon as more than `limit` bytes
    arrive. False when the upload was over the limit."""
    written = 0
    with dest.open("wb") as fh:
        while chunk := source.read(1024 * 1024):
            written += len(chunk)
            if written > limit:
                return False
            fh.write(chunk)
    return True


@router.post("/assessments/{assessment_id}/attachments")
def assessment_upload(assessment_id: int, file: UploadFile):
    trigger_third_party_review = False

    with RunRepository() as repo:
        assessment = repo.get_assessment(assessment_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found")

        # file.filename is client-controlled (the multipart Content-Disposition
        # header) -- strip it to a bare basename before using it in a
        # filesystem path. Path("x") / "/etc/passwd" evaluates to
        # Path("/etc/passwd") (an absolute right-hand side discards the
        # left), and "../" sequences escape dest_dir just as readily, so
        # using the raw filename directly here would be a path-traversal /
        # arbitrary-file-write bug (confirmed by a real threat-assessment
        # run against this exact route).
        filename = Path(file.filename or "upload").name
        if not filename or filename in (".", ".."):
            raise HTTPException(status_code=400, detail="Invalid filename")
        kind = infer_attachment_kind(filename)
        dest_dir = attachment_dir(assessment_id)
        dest_dir.mkdir(parents=True, exist_ok=True)
        # normpath + a prefix check on the resolved directory: the same
        # containment check as before, written in the form CodeQL's
        # py/path-injection query recognizes as a barrier.
        base = os.path.realpath(dest_dir)
        dest_path = os.path.normpath(os.path.join(base, filename))
        if not dest_path.startswith(base + os.sep) or os.path.dirname(dest_path) != base:
            raise HTTPException(status_code=400, detail="Invalid filename")
        dest = Path(dest_path)
        if dest.resolve().parent != Path(base):  # an existing symlink pointing out
            raise HTTPException(status_code=400, detail="Invalid filename")
        # Every kind is capped, and the copy stops at the cap rather than
        # writing the whole upload first (#118). web/security.py already
        # refuses a request whose Content-Length is over the cap; this is
        # the second check, on what was actually received.
        if not _copy_bounded(file.file, dest, docext.MAX_UPLOAD_BYTES):
            dest.unlink(missing_ok=True)
            max_mb = docext.MAX_UPLOAD_BYTES // (1024 * 1024)
            raise HTTPException(status_code=413, detail=f"File too large (max {max_mb}MB)")

        # A .pdf/.docx/.pptx is handed to a parser below; refuse one whose
        # bytes are something else before any parser sees it.
        if kind == "vendor_doc" and not docext.content_matches_extension(dest):
            dest.unlink(missing_ok=True)
            raise HTTPException(
                status_code=415, detail=f"{filename} is not a valid {Path(filename).suffix.lower()[1:].upper()} file"
            )

        new_attachment_id = repo.add_attachment(
            assessment_id=assessment_id, file_path=str(dest), original_name=filename, attachment_kind=kind
        )

        if kind == "ai_bom":
            try:
                summary = parse_ai_bom(dest)
            except AIBOMParseError:
                # Uploaded either way -- the file is still useful reference
                # material even if it doesn't parse as valid AI-BOM.
                pass
            else:
                items = [{"kind": "model", **m} for m in summary.models] + [
                    {"kind": "tool", **t} for t in summary.tools
                ]
                repo.add_ai_bom_items(new_attachment_id, items)

        if kind == "vendor_doc":
            # Extracted once here and cached alongside the original file
            # (rather than re-extracted on every subsequent upload/trigger)
            # -- a vendor doc's content doesn't change after upload.
            text = docext.extract_text(dest)
            _extracted_text_path(dest).write_text(text, encoding="utf-8")
            if assessment.assessment_type == "third_party":
                trigger_third_party_review = True

    if trigger_third_party_review:
        # Auto-triggered, not a separate "Run Assessment" click -- an
        # uploaded vendor document should start informing the assessment
        # immediately. Same background-thread-so-the-request-returns-
        # immediately shape as assessment_trigger_run below (an agent CLI
        # invocation can take minutes); each new upload re-runs the skill
        # against the full current set of vendor documents rather than
        # trying to incrementally update a prior run.
        thread = threading.Thread(
            target=_run_third_party_risk_assessment,
            kwargs={"assessment_id": assessment_id, "project_id": assessment.project_id},
            daemon=True,
        )
        thread.start()

    return RedirectResponse(url=f"/assessments/{assessment_id}", status_code=303)


@router.post("/assessments/{assessment_id}/delete")
def assessment_delete(assessment_id: int):
    with RunRepository() as repo:
        if repo.get_assessment(assessment_id) is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        repo.delete_assessment(assessment_id)
    return {"ok": True}
