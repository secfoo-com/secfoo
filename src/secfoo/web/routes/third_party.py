from __future__ import annotations

from fastapi import APIRouter, Request

from secfoo.storage.repository import RunRepository
from secfoo.web import pagination, third_party_dashboard
from secfoo.web.templating import templates

router = APIRouter()


@router.get("/third-party")
def third_party(request: Request, page: str | None = None, ccm_page: str | None = None):
    with RunRepository() as repo:
        total = repo.count_assessments(assessment_type="third_party")
        assessments_page = pagination.paginate(
            total,
            page,
            base_url="/third-party",
            query_params=request.query_params.multi_items(),
        )
        assessments = repo.list_assessments(
            assessment_type="third_party",
            limit=assessments_page.limit,
            offset=assessments_page.offset,
        )
        assessments_page = assessments_page.with_items(assessments)
        counts = {"total": total}
        models_count, tools_count = repo.ai_bom_counts_total()
        dash = third_party_dashboard.build(repo)

    # The CCM heatmap is a fixed 17-domain table; page it like any other
    # dashboard table instead of letting it scroll (#400).
    ccm_rows_page = pagination.paginate(
        len(dash.ccm_rows),
        ccm_page,
        base_url="/third-party",
        query_params=request.query_params.multi_items(),
        param="ccm_page",
        anchor="ccm",
    )
    ccm_rows = dash.ccm_rows[ccm_rows_page.offset : ccm_rows_page.offset + ccm_rows_page.limit]
    ccm_rows_page = ccm_rows_page.with_items(ccm_rows)

    return templates.TemplateResponse(
        request,
        "third_party.html",
        {
            "assessments": assessments,
            "assessments_page": assessments_page,
            "ccm_rows": ccm_rows,
            "ccm_page": ccm_rows_page,
            "counts": counts,
            "models_count": models_count,
            "tools_count": tools_count,
            "dash": dash,
        },
    )
