"""Correlate live traffic routes observed by runtime sensors with threat-model entry points (#70)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from secfoo.report.architecture import (
    extract_entry_points,
    extract_threat_register_rows,
    extract_trust_boundaries,
)
from secfoo.report.markdown import read_stored_report
from secfoo.runtime.evidence import is_request_route as _is_request_route
from secfoo.storage.repository import RunRepository

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY", "*"})
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _split_method_and_path(route_text: str) -> tuple[str | None, str]:
    cleaned = (route_text or "").strip().strip("`")
    if not cleaned:
        return None, ""
    parts = cleaned.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in _HTTP_METHODS:
        return parts[0].upper(), parts[1].strip()
    return None, cleaned


def _norm_path(path: str) -> str:
    stripped = path.split("?", 1)[0].strip()
    if stripped != "/" and stripped.endswith("/"):
        stripped = stripped.rstrip("/")
    return stripped


def _pattern_to_regex(pattern_path: str) -> re.Pattern[str]:
    segments = [seg for seg in _norm_path(pattern_path).split("/") if seg != ""]
    if not segments:
        return re.compile(r"^/$")
    parts: list[str] = []
    for seg in segments:
        if seg == "*" or re.fullmatch(r"\{[^}]+:\*\}", seg) or seg == "**":
            parts.append(".*")
        elif (
            (seg.startswith("{") and seg.endswith("}"))
            or (seg.startswith("<") and seg.endswith(">"))
            or seg.startswith(":")
        ):
            parts.append("[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile(r"^/" + "/".join(parts) + r"$", re.IGNORECASE)


def match_route(observed_route: str, pattern: str) -> bool:
    """Return True if an observed runtime route matches an `En` route/pattern.

    Supports optional HTTP methods (`POST /upload`, `/upload`), exact paths,
    parameterized segments (`/users/{id}`, `/users/:id`, `/users/<id>`), and
    wildcard prefixes (`/api/*`).
    """
    obs_method, obs_path = _split_method_and_path(observed_route)
    pat_method, pat_path = _split_method_and_path(pattern)
    if not obs_path or not pat_path:
        return False
    if pat_method and pat_method not in {"ANY", "*"} and obs_method and obs_method != pat_method:
        return False
    return bool(_pattern_to_regex(pat_path).match(_norm_path(obs_path)))


@dataclass(frozen=True)
class LiveEntryPoint:
    id: str
    entry_point: str
    interface: str
    route_pattern: str
    boundary_id: str
    boundary_label: str
    matched_routes: list[str] = field(default_factory=list)
    hits: int = 0

    @property
    def citation(self) -> str:
        if self.boundary_label:
            return f"Reached via {self.id} ({self.boundary_id}: {self.boundary_label})"
        if self.boundary_id:
            return f"Reached via {self.id} ({self.boundary_id})"
        return f"Reached via {self.id}"


@dataclass(frozen=True)
class TrafficCorrelation:
    project_id: int
    has_threat_model: bool
    has_live_traffic: bool
    latest_run_uuid: str | None
    live_entry_points: list[LiveEntryPoint]
    unmodeled_routes: list[dict[str, object]]
    live_boundaries: set[str]
    prioritized_threats: list[dict[str, object]]
    route_matches: dict[str, LiveEntryPoint]

    def citation_for_route(self, route: str) -> str | None:
        hit = self.route_matches.get(route)
        return hit.citation if hit else None


def observed_request_routes(conn, project_id: int) -> list[dict[str, object]]:
    """Aggregate live request routes seen for `project_id` from `runtime_evidence`."""
    rows = conn.execute(
        "SELECT route, SUM(count) AS total_hits, MAX(last_seen) AS last_seen "
        "FROM runtime_evidence WHERE project_id = ? GROUP BY route ORDER BY total_hits DESC, route ASC",
        (project_id,),
    ).fetchall()
    result: list[dict[str, object]] = []
    for row in rows:
        route = row["route"] or ""
        if not _is_request_route(route):
            continue
        result.append(
            {
                "route": route,
                "hits": int(row["total_hits"] or 0),
                "last_seen": row["last_seen"] or "",
            }
        )
    return result


def correlate_project_traffic(
    repo: RunRepository,
    project_id: int,
    *,
    report_markdown: str | None = None,
    run_uuid: str | None = None,
) -> TrafficCorrelation:
    """Correlate observed runtime routes for `project_id` with its latest threat model."""
    latest_uuid = run_uuid
    text = report_markdown
    if text is None:
        runs = repo.list_runs(project_id=project_id, skill_id="threat-modeling", status="success", limit=1)
        if runs:
            latest_uuid = runs[0].run_uuid
            if runs[0].report_path:
                text = read_stored_report(runs[0].report_path) or ""

    has_tm = bool(text)
    entry_points = extract_entry_points(text or "")
    boundaries = extract_trust_boundaries(text or "")
    threats = extract_threat_register_rows(text or "")
    observed = observed_request_routes(repo.connection, project_id)

    route_matches: dict[str, LiveEntryPoint] = {}
    matched_by_ep: dict[str, list[dict[str, object]]] = {ep["id"]: [] for ep in entry_points}
    unmodeled_routes: list[dict[str, object]] = []

    for obs in observed:
        obs_route = str(obs["route"])
        matched_ep = next(
            (ep for ep in entry_points if match_route(obs_route, ep.get("route", ""))),
            None,
        )
        if matched_ep is None:
            unmodeled_routes.append(obs)
        else:
            matched_by_ep[matched_ep["id"]].append(obs)

    live_entry_points: list[LiveEntryPoint] = []
    live_boundaries: set[str] = set()
    for ep in entry_points:
        hits_list = matched_by_ep.get(ep["id"], [])
        if not hits_list:
            continue
        b_id = ep.get("boundary", "")
        b_info = boundaries.get(b_id, {})
        b_label = b_info.get("boundary", "")
        if b_id:
            live_boundaries.add(b_id)
        live_ep = LiveEntryPoint(
            id=ep["id"],
            entry_point=ep.get("entry_point", ""),
            interface=ep.get("interface", ""),
            route_pattern=ep.get("route", ""),
            boundary_id=b_id,
            boundary_label=b_label,
            matched_routes=[str(r["route"]) for r in hits_list],
            hits=sum(int(r["hits"]) for r in hits_list),
        )
        live_entry_points.append(live_ep)
        for obs in hits_list:
            route_matches[str(obs["route"])] = live_ep

    prioritized_threats: list[dict[str, object]] = []
    for t in threats:
        b_id = t.get("boundary", "").strip()
        seen = bool(b_id and b_id in live_boundaries)
        disp = t.get("disposition", "").strip().lower()
        sev = _SEVERITY_RANK.get(t.get("severity", "").strip().lower(), -1)
        prioritized_threats.append(
            {
                **t,
                "seen_in_production": seen,
                "_sort_key": (1 if disp == "gap" else 0, 1 if seen else 0, sev),
            }
        )
    prioritized_threats.sort(key=lambda item: item["_sort_key"], reverse=True)
    for item in prioritized_threats:
        item.pop("_sort_key", None)

    return TrafficCorrelation(
        project_id=project_id,
        has_threat_model=has_tm,
        has_live_traffic=bool(observed),
        latest_run_uuid=latest_uuid,
        live_entry_points=live_entry_points,
        unmodeled_routes=unmodeled_routes,
        live_boundaries=live_boundaries,
        prioritized_threats=prioritized_threats,
        route_matches=route_matches,
    )
