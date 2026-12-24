"""Per-project runtime health, live coverage, activity feed, and alerts (#72)."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone

from secfoo import osv
from secfoo.report.sca import vulnerability_key
from secfoo.runtime.alerts import (
    STALE_AFTER_SECONDS,
    configured_webhook_url,
    parse_iso_timestamp,
)
from secfoo.runtime.evidence import is_request_route
from secfoo.storage.repository import RunRepository


def _format_window(minutes: float) -> str:
    if minutes >= 1440:
        return f"{minutes / 1440:.1f}d"
    if minutes >= 60:
        return f"{minutes / 60:.1f}h"
    if minutes >= 1:
        return f"{minutes:.0f}m"
    if minutes > 0:
        return "<1m"
    return "—"


@dataclass(frozen=True)
class RuntimeDashboard:
    project_id: int
    project_display_name: str
    sensors: list[dict[str, object]]
    healthy_count: int
    stale_count: int
    functions_executed: int
    functions_total: int
    coverage_pct: int | None
    routes_seen: list[dict[str, object]]
    newly_loaded_packages: list[dict[str, object]]
    runtime_findings: list[dict[str, object]]
    reached_functions: list[dict[str, object]]
    alert_webhook_configured: bool
    packages_total: int = 0
    findings_total: int = 0

    def as_json(self) -> dict[str, object]:
        return {
            "project_id": self.project_id,
            "project_display_name": self.project_display_name,
            "sensors": self.sensors,
            "healthy_count": self.healthy_count,
            "stale_count": self.stale_count,
            "coverage": {
                "functions_executed": self.functions_executed,
                "functions_total": self.functions_total,
                "percent": self.coverage_pct,
                "routes_seen": self.routes_seen,
            },
            "newly_loaded_packages": self.newly_loaded_packages,
            "runtime_findings": self.runtime_findings,
            "reached_functions": self.reached_functions,
            "alert_webhook_configured": self.alert_webhook_configured,
        }


def build(
    repo: RunRepository,
    project_id: int,
    *,
    now: datetime | None = None,
    packages_limit: int = 30,
    packages_offset: int = 0,
    findings_limit: int = 50,
    findings_offset: int = 0,
) -> RuntimeDashboard | None:
    """Build read-only sensor health, live coverage, and recent activity state for `project_id`."""
    project = repo.get_project(project_id)
    if project is None:
        return None

    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    conn = repo.connection

    sca_findings = repo.list_sca_findings(project_id=project_id)
    sca_by_fp = {f.fingerprint: f for f in sca_findings}
    sca_by_pkg: dict[tuple[str, str], str] = {}
    for f in sca_findings:
        eco = (osv.normalize_ecosystem(f.ecosystem) or f.ecosystem or "").lower()
        key = vulnerability_key(
            f.ecosystem, f.package, f.version or "", f.cve or f.issue or ""
        )
        sca_by_pkg.setdefault((eco, f.package.lower()), f"/activities/sca-reachability/vulnerabilities/{key}")
        sca_by_pkg.setdefault(("", f.package.lower()), f"/activities/sca-reachability/vulnerabilities/{key}")

    sessions_rows = conn.execute(
        "SELECT id, app, env, started_at, ended_at, app_functions_total, app_functions_executed "
        "FROM runtime_sessions WHERE project_id = ? ORDER BY COALESCE(started_at, '') DESC",
        (project_id,),
    ).fetchall()

    # Observation windows & hit counts per (app, env) and overall coverage
    window_by_app_env: dict[tuple[str, str], tuple[datetime | None, datetime | None]] = {}
    functions_total = 0
    functions_executed = 0
    for s in sessions_rows:
        functions_total = max(functions_total, int(s["app_functions_total"] or 0))
        functions_executed = max(functions_executed, int(s["app_functions_executed"] or 0))
        s_start = parse_iso_timestamp(s["started_at"])
        s_end = parse_iso_timestamp(s["ended_at"]) or ref_now
        app_key = (s["app"] or "", s["env"] or "")
        prev_start, prev_end = window_by_app_env.get(app_key, (None, None))
        if s_start and (prev_start is None or s_start < prev_start):
            prev_start = s_start
        if s_end and (prev_end is None or s_end > prev_end):
            prev_end = s_end
        window_by_app_env[app_key] = (prev_start, prev_end)

    hits_by_app_env: dict[tuple[str, str], int] = defaultdict(int)
    route_stats: dict[str, dict[str, object]] = {}
    reached_functions: list[dict[str, object]] = []
    ev_rows = conn.execute(
        "SELECT e.finding_fingerprint, e.symbol, e.route, e.auth, e.count, e.last_seen, s.app, s.env "
        "FROM runtime_evidence e JOIN runtime_sessions s ON s.id = e.session_id "
        "WHERE e.project_id = ? ORDER BY COALESCE(e.last_seen, '') DESC, e.count DESC",
        (project_id,),
    ).fetchall()
    for row in ev_rows:
        hits_by_app_env[(row["app"] or "", row["env"] or "")] += int(row["count"] or 0)
        route = row["route"] or ""
        fp = row["finding_fingerprint"]
        finding = sca_by_fp.get(fp)
        if finding is not None:
            v_key = vulnerability_key(
                finding.ecosystem, finding.package, finding.version or "", finding.cve or finding.issue or ""
            )
            link = f"/activities/sca-reachability/vulnerabilities/{v_key}"
            pkg_label = f"{finding.package}@{finding.version or '?'}"
            severity = finding.severity
        else:
            link = "/activities/sca-reachability"
            pkg_label = row["symbol"]
            severity = "unknown"

        if is_request_route(route):
            r_entry = route_stats.setdefault(
                route, {"route": route, "hits": 0, "auth_states": set(), "findings": set()}
            )
            r_entry["hits"] = int(r_entry["hits"]) + int(row["count"] or 0)
            if row["auth"]:
                r_entry["auth_states"].add(row["auth"])
            r_entry["findings"].add(fp)
            reached_functions.append(
                {
                    "finding_fingerprint": fp,
                    "package": pkg_label,
                    "severity": severity,
                    "symbol": row["symbol"],
                    "route": route,
                    "auth": row["auth"] or "unknown",
                    "count": int(row["count"] or 0),
                    "last_seen": row["last_seen"] or "",
                    "link": link,
                }
            )

    routes_seen = sorted(
        (
            {
                "route": r["route"],
                "hits": r["hits"],
                "auth_states": sorted(r["auth_states"]),
                "findings_count": len(r["findings"]),
            }
            for r in route_stats.values()
        ),
        key=lambda r: int(r["hits"]),
        reverse=True,
    )

    sensors_rows = conn.execute(
        "SELECT sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at "
        "FROM runtime_sensors WHERE project_id = ? ORDER BY last_heartbeat_at DESC, sensor_id ASC",
        (project_id,),
    ).fetchall()
    sensors: list[dict[str, object]] = []
    healthy_count = 0
    stale_count = 0
    for s in sensors_rows:
        last_hb = parse_iso_timestamp(s["last_heartbeat_at"])
        first_seen = parse_iso_timestamp(s["first_seen_at"])
        seconds_since_hb = (ref_now - last_hb).total_seconds() if last_hb else float("inf")
        is_stale = seconds_since_hb > STALE_AFTER_SECONDS
        status = "stale" if is_stale else "healthy"
        if is_stale:
            stale_count += 1
        else:
            healthy_count += 1

        app_name = s["app"] or ""
        env_name = s["env"] or ""
        win_start, win_end = window_by_app_env.get((app_name, env_name), (None, None))
        start_dt = min(d for d in (first_seen, win_start) if d is not None) if (first_seen or win_start) else None
        end_dt = max(d for d in (last_hb, win_end) if d is not None) if (last_hb or win_end) else ref_now
        obs_minutes = max((end_dt - start_dt).total_seconds() / 60.0, 0.0) if start_dt else 0.0
        total_hits = hits_by_app_env.get((app_name, env_name), 0)
        epm = round(total_hits / max(obs_minutes, 1.0), 1) if total_hits else 0.0

        sensors.append(
            {
                "sensor_id": s["sensor_id"],
                "app": app_name or "—",
                "env": env_name or "—",
                "version": s["version"] or "—",
                "instances": s["instances"] if s["instances"] is not None else "—",
                "last_heartbeat_at": s["last_heartbeat_at"],
                "events_per_minute": epm,
                "dropped_total": int(s["dropped_total"] or 0),
                "observation_window": _format_window(obs_minutes),
                "status": status,
            }
        )

    packages_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM runtime_packages p JOIN runtime_sessions s ON s.id = p.session_id "
            "WHERE p.project_id = ?",
            (project_id,),
        ).fetchone()[0]
    )
    pkg_rows = conn.execute(
        "SELECT p.ecosystem, p.package, p.version, p.first_seen, s.app, s.env "
        "FROM runtime_packages p JOIN runtime_sessions s ON s.id = p.session_id "
        "WHERE p.project_id = ? ORDER BY COALESCE(p.first_seen, '') DESC, p.id DESC LIMIT ? OFFSET ?",
        (project_id, max(1, packages_limit), max(0, packages_offset)),
    ).fetchall()
    newly_loaded_packages = [
        {
            "ecosystem": r["ecosystem"],
            "package": r["package"],
            "version": r["version"],
            "app": r["app"] or "—",
            "env": r["env"] or "—",
            "first_seen": r["first_seen"] or "",
            "link": (
                sca_by_pkg.get(((r["ecosystem"] or "").lower(), r["package"].lower()))
                or sca_by_pkg.get(("", r["package"].lower()))
                or "/activities/sca-reachability"
            ),
        }
        for r in pkg_rows
    ]

    findings_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM runtime_findings WHERE project_id = ?",
            (project_id,),
        ).fetchone()[0]
    )
    rf_rows = conn.execute(
        "SELECT kind, ecosystem, package, version, advisory, scanned_versions, apps, last_seen_at "
        "FROM runtime_findings WHERE project_id = ? ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?",
        (project_id, max(1, findings_limit), max(0, findings_offset)),
    ).fetchall()
    runtime_findings: list[dict[str, object]] = []
    for r in rf_rows:
        try:
            scanned = json.loads(r["scanned_versions"] or "[]")
        except ValueError:
            scanned = []
        try:
            apps = json.loads(r["apps"] or "[]")
        except ValueError:
            apps = []
        link = (
            sca_by_pkg.get(((r["ecosystem"] or "").lower(), r["package"].lower()))
            or sca_by_pkg.get(("", r["package"].lower()))
            or "/activities/sca-reachability"
        )
        runtime_findings.append(
            {
                "kind": r["kind"],
                "ecosystem": r["ecosystem"],
                "package": r["package"],
                "version": r["version"],
                "advisory": r["advisory"],
                "scanned_versions": ", ".join(scanned) if isinstance(scanned, list) and scanned else "—",
                "apps": ", ".join(apps) if isinstance(apps, list) and apps else "—",
                "last_seen_at": r["last_seen_at"],
                "link": link,
            }
        )

    coverage_pct = round(functions_executed / functions_total * 100) if functions_total > 0 else None

    return RuntimeDashboard(
        project_id=project_id,
        project_display_name=project.display_name,
        sensors=sensors,
        healthy_count=healthy_count,
        stale_count=stale_count,
        functions_executed=functions_executed,
        functions_total=functions_total,
        coverage_pct=coverage_pct,
        routes_seen=routes_seen,
        newly_loaded_packages=newly_loaded_packages,
        runtime_findings=runtime_findings,
        reached_functions=reached_functions,
        alert_webhook_configured=bool(configured_webhook_url()),
        packages_total=packages_total,
        findings_total=findings_total,
    )
