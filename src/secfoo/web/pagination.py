"""Shared server-side pagination helpers for the dashboard web UI."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Generic, TypeVar
from urllib.parse import urlencode

T = TypeVar("T")

PAGE_SIZE = 10


def parse_page(raw: str | int | None) -> int:
    """Parse a 1-based page number; missing, invalid, or non-positive values become 1."""
    if isinstance(raw, bool) or raw is None:
        return 1
    try:
        value = int(str(raw).strip())
    except ValueError:
        return 1
    return max(value, 1)


def _build_url(base_url: str, params: list[tuple[str, str]], anchor: str) -> str:
    query = urlencode(params)
    url = f"{base_url}?{query}" if query else base_url
    return f"{url}#{anchor}" if anchor else url


def _page_numbers(current: int, pages: int) -> list[int | None]:
    """Return page numbers to display, using None for collapsed gaps (ellipses)."""
    if pages <= 7:
        return list(range(1, pages + 1))
    shown = {1, pages}
    for num in range(max(1, current - 1), min(pages, current + 1) + 1):
        shown.add(num)
    ordered = sorted(shown)
    result: list[int | None] = []
    for idx, num in enumerate(ordered):
        if idx > 0 and num - ordered[idx - 1] > 1:
            result.append(None)
        result.append(num)
    return result


@dataclass(frozen=True)
class Page(Generic[T]):
    items: list[T]
    page: int
    pages: int
    total: int
    page_size: int
    first: int
    last: int
    offset: int
    limit: int
    prev_url: str | None
    next_url: str | None
    page_links: list[tuple[int | None, str | None]]
    param: str = "page"

    def with_items(self, items: list[T]) -> Page[T]:
        return replace(self, items=items)


def paginate(
    total: int,
    page: str | int | None = 1,
    *,
    base_url: str = "",
    query_params: Mapping[str, object] | Iterable[tuple[str, object]] | None = None,
    param: str = "page",
    page_size: int = PAGE_SIZE,
    items: list[T] | None = None,
    anchor: str = "",
) -> Page[T]:
    """Compute a clamped 1-based Page with links preserving all other query parameters."""
    if page_size < 1:
        raise ValueError(f"page_size must be >= 1, got {page_size}")
    safe_total = max(0, total)
    pages = max(1, (safe_total + page_size - 1) // page_size) if safe_total > 0 else 1
    current = min(parse_page(page), pages)
    offset = (current - 1) * page_size
    first = offset + 1 if safe_total > 0 else 0
    last = min(current * page_size, safe_total) if safe_total > 0 else 0

    pairs: list[tuple[str, object]]
    if query_params is None:
        pairs = []
    elif isinstance(query_params, Mapping):
        pairs = list(query_params.items())
    else:
        pairs = list(query_params)
    kept = [(str(k), str(v)) for k, v in pairs if k != param and v not in (None, "")]

    def link_for(target: int) -> str:
        return _build_url(base_url, [*kept, (param, str(target))], anchor)

    prev_url = link_for(current - 1) if current > 1 else None
    next_url = link_for(current + 1) if current < pages else None
    page_links = (
        [(num, link_for(num) if num is not None else None) for num in _page_numbers(current, pages)]
        if safe_total > 0 and pages > 1
        else []
    )
    return Page(
        items=list(items) if items is not None else [],
        page=current,
        pages=pages,
        total=safe_total,
        page_size=page_size,
        first=first,
        last=last,
        offset=offset,
        limit=page_size,
        prev_url=prev_url,
        next_url=next_url,
        page_links=page_links,
        param=param,
    )
