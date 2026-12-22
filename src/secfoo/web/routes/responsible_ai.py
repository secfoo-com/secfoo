from __future__ import annotations

from fastapi import APIRouter, Request

from secfoo.storage.repository import RunRepository
from secfoo.web import pagination
from secfoo.web.templating import templates

router = APIRouter()


@router.get("/responsible-ai")
def responsible_ai(request: Request, page: str | None = None):
    with RunRepository() as repo:
        # Rated assessments come back as lightweight rows: the stat cards
        # need every one of them, but only the current page is rendered.
        rated = repo.responsible_ai_rated_assessments()

    high_risk = sum(1 for a in rated if a["responsible_ai_risk"] == "high-risk")
    moderate_risk = sum(1 for a in rated if a["responsible_ai_risk"] == "moderate")
    low_risk = sum(1 for a in rated if a["responsible_ai_risk"] == "low-risk")
    provisional = sum(1 for a in rated if a["responsible_ai_status"] == "provisional")

    page_obj = pagination.paginate(
        len(rated),
        page,
        base_url="/responsible-ai",
        query_params=request.query_params.multi_items(),
    )
    page_assessments = rated[page_obj.offset : page_obj.offset + page_obj.limit]
    page_obj = page_obj.with_items(page_assessments)

    return templates.TemplateResponse(
        request,
        "responsible_ai.html",
        {
            "assessments": page_assessments,
            "page": page_obj,
            "high_risk": high_risk,
            "moderate_risk": moderate_risk,
            "low_risk": low_risk,
            "provisional": provisional,
            "total": len(rated),
        },
    )
