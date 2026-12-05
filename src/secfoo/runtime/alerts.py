"""Optional webhook alerting for runtime monitoring events (#72).

Fires at most once per alert condition (tracked in `runtime_alerts_sent`) to
`[runtime] alert_webhook` in `~/.secfoo/config.toml`:
  - `reached_from_traffic`: vulnerable function first hit during live traffic
  - `new_advisory`: newly discovered advisory against a running package version
  - `sensor_stale`: connected sensor missed >= 3 heartbeats

Payloads carry finding fingerprint, app, env, and a deep link — never stack
samples or source frames.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from urllib.parse import urlsplit

from secfoo.settings import ConfigError, load_config

logger = logging.getLogger(__name__)

ALERT_TIMEOUT_SECONDS = 5
HEARTBEAT_INTERVAL_SECONDS = 30
MISSED_HEARTBEATS_FOR_STALE = 3
STALE_AFTER_SECONDS = HEARTBEAT_INTERVAL_SECONDS * MISSED_HEARTBEATS_FOR_STALE

Sender = Callable[[str, dict], None]


def parse_iso_timestamp(ts: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime, or None if invalid."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except ValueError:
        return None


def post_webhook(url: str, payload: dict) -> None:
    """POST JSON `payload` to user-configured `url` (`http://` or `https://`)."""
    if not url.startswith(("https://", "http://")):
        raise ValueError("Refusing non-HTTP webhook URL")
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    request = urllib.request.Request(  # nosec B310 -- scheme validated above from user config
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "secfoo-runtime-alerts"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=ALERT_TIMEOUT_SECONDS) as resp:  # nosec B310
            resp.read(256)
    except (urllib.error.URLError, OSError) as exc:
        # Log hostname only: Slack/Teams-style webhook URLs carry secret tokens in the path.
        host = urlsplit(url).hostname or "<unknown>"
        logger.warning("Runtime alert webhook delivery failed for host %s: %s", host, exc)


def dispatch_webhook(url: str, payload: dict) -> None:
    """Background-task wrapper so monkeypatched `post_webhook` is resolved at delivery time."""
    post_webhook(url, payload)


def configured_webhook_url() -> str | None:
    try:
        return load_config().runtime_alert_webhook
    except ConfigError as exc:
        logger.warning("Ignoring invalid runtime webhook config: %s", exc)
        return None


def _claim_alert(conn, *, project_id: int, event_type: str, target_key: str) -> bool:
    """Record a deduplication claim within the caller's active transaction."""
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        "INSERT OR IGNORE INTO runtime_alerts_sent (project_id, event_type, target_key, sent_at) "
        "VALUES (?, ?, ?, ?)",
        (project_id, event_type, target_key, now),
    )
    return cur.rowcount > 0


def clear_alert(conn, *, project_id: int, event_type: str, target_key: str) -> None:
    """Reset deduplication once a sensor recovers (caller owns transaction commit)."""
    conn.execute(
        "DELETE FROM runtime_alerts_sent WHERE project_id = ? AND event_type = ? AND target_key = ?",
        (project_id, event_type, target_key),
    )


def emit_alert(
    conn,
    *,
    project_id: int,
    event_type: str,
    target_key: str,
    app: str | None = None,
    env: str | None = None,
    finding_fingerprint: str | None = None,
    link: str,
    details: dict[str, object] | None = None,
    webhook_url: str | None = None,
    sender: Sender | None = None,
) -> bool:
    """Deduplicate and schedule/deliver a sanitized runtime alert payload.

    Claims the row on `conn` without committing so the caller keeps control of its
    transaction boundary; pass `sender` (e.g. FastAPI `BackgroundTasks`) to run the
    network POST outside the caller's request handler.
    """
    url = webhook_url if webhook_url is not None else configured_webhook_url()
    if not url:
        return False
    if not _claim_alert(conn, project_id=project_id, event_type=event_type, target_key=target_key):
        return False
    payload: dict[str, object] = {
        "event": event_type,
        "project_id": project_id,
        "finding_fingerprint": finding_fingerprint,
        "app": app,
        "env": env,
        "link": link,
        "sent_at": datetime.now(timezone.utc).isoformat(),
    }
    if details:
        # Never forward stack traces or entry frames in webhook payloads.
        safe_details = {k: v for k, v in details.items() if k not in {"stack_sample", "entry_frame"}}
        if safe_details:
            payload["details"] = safe_details
    (sender or dispatch_webhook)(url, payload)
    return True


def detect_stale_sensors(
    conn,
    *,
    project_id: int | None = None,
    now: datetime | None = None,
    webhook_url: str | None = None,
    sender: Sender | None = None,
) -> list[str]:
    """Emit `sensor_stale` alerts for sensors whose heartbeat exceeded STALE_AFTER_SECONDS.

    Caller owns transaction commit on `conn`; pass `sender` to deliver webhooks off-loop.
    Returns the list of sensor IDs newly marked stale.
    """
    resolved_url = webhook_url if webhook_url is not None else configured_webhook_url()
    if not resolved_url:
        return []
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    query = (
        "SELECT s.project_id, s.sensor_id, s.app, s.env, s.last_heartbeat_at "
        "FROM runtime_sensors s "
        "LEFT JOIN runtime_alerts_sent a "
        "ON a.project_id = s.project_id AND a.event_type = 'sensor_stale' AND a.target_key = s.sensor_id "
        "WHERE a.target_key IS NULL"
    )
    params: list[object] = []
    if project_id is not None:
        query += " AND s.project_id = ?"
        params.append(project_id)
    rows = conn.execute(query, params).fetchall()
    alerted: list[str] = []
    for s in rows:
        last_hb = parse_iso_timestamp(s["last_heartbeat_at"])
        seconds_since_hb = (ref_now - last_hb).total_seconds() if last_hb else float("inf")
        if seconds_since_hb <= STALE_AFTER_SECONDS:
            continue
        pid = int(s["project_id"])
        if emit_alert(
            conn,
            project_id=pid,
            event_type="sensor_stale",
            target_key=s["sensor_id"],
            app=s["app"],
            env=s["env"],
            link=f"/projects/{pid}/runtime",
            details={"sensor_id": s["sensor_id"], "last_heartbeat_at": s["last_heartbeat_at"]},
            webhook_url=resolved_url,
            sender=sender,
        ):
            alerted.append(str(s["sensor_id"]))
    return alerted
