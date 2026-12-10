"""Enterprise portal sync client: reads/writes ~/.secfoo/cloud.toml
(`secfoo cloud login/logout`) and pushes completed runs to the portal's
ingestion API (`secfoo cloud sync`, and the best-effort auto-push hook in
runner.py).

Uses stdlib `urllib.request` rather than adding an HTTP client dependency
-- same precedent as `secfoo vendor mermaid` in cli.py. Reading
`cloud.toml` reuses the same `tomllib`/`tomli` shim settings.py already
uses; there's no TOML *writer* dependency anywhere in the codebase, so
writing is a small hand-rolled serializer -- safe here because this file
only ever holds two plain strings (an API key, a URL), never arbitrary
user-authored TOML.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from secfoo.config import CLOUD_CONFIG_PATH, write_private_text
from secfoo.egress import PORTAL_HOST, EgressError, require_origin
from secfoo.storage.models import AssessmentRecord, RunRecord
from secfoo.storage.repository import RunRepository

DEFAULT_PORTAL_URL = "https://app.secfoo.com"
REQUEST_TIMEOUT_SECONDS = 15
OUTBOX_FLUSH_BUDGET_SECONDS = 2.0

# Portal keys are `sfc_ingest_` or `sfc_view_` plus url-safe token material.
# Sync may use only the ingest form.
# A view key logs into the browser and must never upload a report.
_INGEST_KEY_RE = re.compile(r"^sfc_ingest_[A-Za-z0-9_-]+$")
_VIEW_KEY_RE = re.compile(r"^sfc_view_[A-Za-z0-9_-]+$")
_ANY_KEY_RE = re.compile(r"sfc_(?:ingest|view)_[A-Za-z0-9_-]+")
_TRIGGER_ALLOWED_KEYS = frozenset(
    {
        "source",
        "host",
        "host_version",
        "recipe",
        "recipe_version",
        "event",
        "mode",
        "decision",
        "session_ref",
    }
)


class CloudError(RuntimeError):
    pass


@dataclass(frozen=True)
class CloudConfig:
    api_key: str
    portal_url: str = DEFAULT_PORTAL_URL


def key_kind(api_key: str) -> str | None:
    """`ingest`, `view`, or None when the string is not a portal key."""
    key = (api_key or "").strip()
    if _INGEST_KEY_RE.fullmatch(key):
        return "ingest"
    if _VIEW_KEY_RE.fullmatch(key):
        return "view"
    return None


def _require_ingest_key(api_key: str) -> str:
    key = (api_key or "").strip()
    if key_kind(key) != "ingest":
        raise CloudError(
            "Sync refused: app.secfoo.com accepts an ingest key (sfc_ingest_...) only. "
            "The report was not uploaded."
        )
    return key


def _toml_escape(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise CloudError("cloud config values must not contain newlines")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def redact_key_text(text: str) -> str:
    """Strip any portal API key from error strings before storing or displaying."""
    return _ANY_KEY_RE.sub("sfc_***", text or "")


def _install_salt_path() -> Path:
    return CLOUD_CONFIG_PATH.parent / "session-salt"


def _get_or_create_salt(salt_path: Path | None = None) -> str:
    target = salt_path or _install_salt_path()
    try:
        if target.is_file():
            existing = target.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        target.parent.mkdir(parents=True, exist_ok=True)
        salt = secrets.token_hex(16)
        write_private_text(target, salt + "\n")
        return salt
    except OSError:
        return "secfoo-ephemeral-salt"


def sanitize_trigger(
    raw: dict[str, object] | None,
    *,
    raw_session_id: str | None = None,
    salt_path: Path | None = None,
) -> dict[str, object] | None:
    """Return a clean trigger provenance dict without any PII, prompts, or transcripts (#241)."""
    if raw is None and not raw_session_id:
        return None
    src = dict(raw or {})
    cleaned: dict[str, object] = {k: src[k] for k in _TRIGGER_ALLOWED_KEYS if k in src}
    sess = raw_session_id or src.get("session_id")
    if isinstance(sess, str) and sess.strip() and "session_ref" not in cleaned:
        salt = _get_or_create_salt(salt_path)
        cleaned["session_ref"] = hashlib.sha256(f"{salt}:{sess.strip()}".encode()).hexdigest()
    return cleaned or None


def _env_credentials() -> tuple[str | None, str]:
    key = (os.environ.get("SECFOO_CLOUD_API_KEY") or "").strip() or None
    if key is None:
        key = (os.environ.get("SECFOO_API_KEY") or "").strip() or None
    if key is None:
        key_file = (os.environ.get("SECFOO_API_KEY_FILE") or "").strip()
        if key_file:
            try:
                key = Path(key_file).read_text(encoding="utf-8").strip() or None
            except OSError:
                key = None
    portal = (
        (os.environ.get("SECFOO_CLOUD_PORTAL_URL") or "").strip()
        or (os.environ.get("SECFOO_SERVER") or "").strip()
        or DEFAULT_PORTAL_URL
    )
    return key, portal


def load_cloud_config(path: Path | None = None) -> CloudConfig | None:
    """Returns None if no cloud config exists yet (cloud sync is entirely
    optional/additive) -- callers treat that as "not logged in", not an
    error.

    When `path` is omitted, `SECFOO_CLOUD_API_KEY` (plus optional
    `SECFOO_CLOUD_PORTAL_URL`) takes precedence over `~/.secfoo/cloud.toml`
    so CLI runs, `runner.py`, and `secfoo mcp serve` share one config source.
    """
    if path is None:
        env_key, env_portal = _env_credentials()
        if env_key is not None:
            return CloudConfig(
                api_key=_require_ingest_key(env_key),
                portal_url=_portal_origin(env_portal),
            )
    target = path or CLOUD_CONFIG_PATH
    if not target.exists():
        return None
    try:
        data = tomllib.loads(target.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise CloudError(f"{target}: invalid TOML: {exc}") from exc
    api_key = data.get("api_key")
    if not api_key:
        raise CloudError(f"{target}: missing api_key")
    return CloudConfig(
        api_key=_require_ingest_key(api_key),
        portal_url=_portal_origin(data.get("portal_url") or DEFAULT_PORTAL_URL),
    )


def resolve_cloud_status(path: Path | None = None) -> tuple[CloudConfig | None, dict[str, object]]:
    """Inspect env / `cloud.toml` without raising or exposing raw credentials.

    Returns `(ingest_config_or_none, status_dict)` where `uploads_enabled` is
    True strictly for valid `sfc_ingest_*` keys.
    """
    raw_key, raw_url = _env_credentials()
    if raw_key is None:
        target = path or CLOUD_CONFIG_PATH
        if target.exists():
            try:
                data = tomllib.loads(target.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError):
                data = {}
            raw_key = str(data.get("api_key") or "").strip() or None
            raw_url = str(data.get("portal_url") or "").strip() or DEFAULT_PORTAL_URL
    if not raw_key:
        return None, {
            "mode": "local",
            "uploads_enabled": False,
            "key_kind": "none",
            "portal_url": None,
        }
    try:
        portal_url = _portal_origin(raw_url)
    except CloudError:
        portal_url = DEFAULT_PORTAL_URL
    kind = key_kind(raw_key)
    if kind == "ingest":
        return CloudConfig(api_key=raw_key, portal_url=portal_url), {
            "mode": "connected",
            "uploads_enabled": True,
            "key_kind": "ingest",
            "portal_url": portal_url,
        }
    if kind == "view":
        return None, {
            "mode": "local",
            "uploads_enabled": False,
            "key_kind": "view",
            "portal_url": portal_url,
        }
    return None, {
        "mode": "local",
        "uploads_enabled": False,
        "key_kind": "invalid",
        "portal_url": None,
    }


def save_cloud_config(config: CloudConfig, path: Path | None = None) -> None:
    path = path or CLOUD_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    portal_url = _portal_origin(config.portal_url)
    api_key = _require_ingest_key(config.api_key)
    write_private_text(
        path,
        f'api_key = "{_toml_escape(api_key)}"\n'
        f'portal_url = "{_toml_escape(portal_url)}"\n',
    )


def delete_cloud_config(path: Path | None = None) -> None:
    (path or CLOUD_CONFIG_PATH).unlink(missing_ok=True)


def _portal_origin(url: str) -> str:
    try:
        return require_origin(url, host=PORTAL_HOST)
    except EgressError as exc:
        raise CloudError(str(exc)) from exc


def _request(url: str, *, api_key: str, payload: dict | None = None, timeout: float | None = None) -> dict:
    parts = urlsplit(url)
    url = _portal_origin(f"{parts.scheme}://{parts.netloc}") + (parts.path or "")
    headers = {"Authorization": f"Bearer {api_key}"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)  # nosec B310 -- user-configured portal URL
    try:
        with urllib.request.urlopen(request, timeout=timeout or REQUEST_TIMEOUT_SECONDS) as response:  # nosec B310 -- user-configured portal URL, same trust as MCP settings
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise CloudError(f"Portal returned {exc.code}: {detail or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise CloudError(f"Could not reach the portal: {exc.reason}") from exc
    except (OSError, http.client.HTTPException) as exc:
        # urlopen wraps only connect/send errors in URLError: a timeout
        # waiting for the response, a reset or a truncated body arrives bare.
        raise CloudError(f"Could not reach the portal: {exc}") from exc
    except ValueError as exc:
        raise CloudError(f"Portal returned a response that is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise CloudError("Portal returned a response that is not a JSON object")
    return data


def whoami(config: CloudConfig, *, timeout: float | None = None) -> dict:
    """Validates a key against the portal -- used interactively by
    `secfoo cloud login`/`status`, where a failure should be reported to
    the user, unlike push_run's silent-failure contract.
    """
    return _request(f"{config.portal_url.rstrip('/')}/api/v1/whoami", api_key=config.api_key, timeout=timeout)


def push_run(
    config: CloudConfig,
    *,
    run: RunRecord,
    project_identifier: str,
    project_kind: str,
    report_markdown: str,
    assessment: AssessmentRecord | None = None,
    timeout: float | None = None,
) -> None:
    """Pushes one completed run to the portal. Raises CloudError on any
    failure -- callers that must never fail the local run over this
    (runner.py's auto-push hook) catch it; `secfoo cloud sync`, run
    interactively, lets it surface per-run instead.

    The report is sent only after the portal's whoami endpoint confirms
    this exact key is scope `ingest`. A view key, a revoked key, or any
    other string never gets as far as the upload.

    `assessment`, when given, is the case file this run is attached to
    locally -- included so the portal's Assessments register actually
    gets populated instead of only ever seeing bare runs (the gap that
    made every synced run show up under its Activity page but never as
    an assessment). Keyed by `assessment.assessment_uuid`, not the local
    autoincrement id, since that id only means something within this
    one machine's SQLite file -- see schema.sql's comment on that column.
    """
    api_key = _require_ingest_key(config.api_key)
    confirmed = CloudConfig(api_key=api_key, portal_url=config.portal_url)
    identity = whoami(confirmed, timeout=timeout)
    if identity.get("scope") != "ingest":
        raise CloudError(
            "Sync refused: the portal did not accept this key as an ingest key. "
            "The report was not uploaded."
        )
    capabilities = identity.get("capabilities") or []
    if run.status != "success" and "run_outcomes_v1" not in capabilities:
        raise CloudError(
            f"Portal does not advertise run_outcomes_v1 capability; keeping non-success run ({run.status}) local."
        )

    run_payload: dict[str, object] = {
        "skill_id": run.skill_id,
        "skill_name": run.skill_name,
        "agent_id": run.agent_id,
        "status": run.status,
        "exit_code": run.exit_code,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "duration_seconds": run.duration_seconds,
        "input_tokens": run.input_tokens,
        "output_tokens": run.output_tokens,
        "cost_usd": run.cost_usd,
        "confluence_urls": run.confluence_urls,
        # Memory Bank: an incremental run's file scope, so the portal's
        # findings lifecycle closes only what this run actually scanned.
        "scan_scope": run.scan_scope,
    }
    if run.trigger is not None:
        run_payload["trigger"] = sanitize_trigger(run.trigger)

    payload = {
        "client_run_uuid": run.run_uuid,
        "project": {
            "identifier": project_identifier,
            "display_name": run.project_display_name or project_identifier,
            "kind": project_kind,
        },
        "run": run_payload,
        "report_markdown": report_markdown,
        "cli_version": _cli_version(),
    }
    if assessment is not None:
        payload["assessment"] = {
            "assessment_uuid": assessment.assessment_uuid,
            "assessment_type": assessment.assessment_type,
            "status": assessment.status,
            "application_id": assessment.application_id,
            "sar_number": assessment.sar_number,
            "reviewer": assessment.reviewer,
            "review_date": assessment.review_date,
            "notes": assessment.notes,
        }
    _request(f"{confirmed.portal_url.rstrip('/')}/api/v1/runs", api_key=api_key, payload=payload, timeout=timeout)


def _cli_version() -> str:
    from secfoo.__about__ import __version__

    return __version__


def sync_run(repo: RunRepository, run_uuid: str, config: CloudConfig, *, timeout: float | None = None) -> None:
    """Pushes one already-completed local run to the portal and marks it
    synced on success. Raises CloudError (from push_run) or ValueError (if
    the run/project can't be found locally) -- never swallows anything
    itself; callers decide what "best-effort" means for them (runner.py's
    hook catches broadly, `secfoo cloud sync` reports failures per-run).
    """
    run = repo.get_run(run_uuid)
    if run is None:
        raise ValueError(f"No local run with id {run_uuid}")
    project = repo.get_project(run.project_id)
    if project is None:
        raise ValueError(f"No local project for run {run_uuid}")

    report_markdown = ""
    if run.report_path and Path(run.report_path).is_file():
        report_markdown = Path(run.report_path).read_text(encoding="utf-8", errors="replace")

    assessment = repo.get_assessment(run.assessment_id) if run.assessment_id else None

    push_run(
        config,
        run=run,
        project_identifier=project.identifier,
        project_kind=project.kind,
        report_markdown=report_markdown,
        assessment=assessment,
        timeout=timeout,
    )
    repo.mark_run_synced(run_uuid)


def flush_outbox(
    repo: RunRepository,
    *,
    time_budget_seconds: float = OUTBOX_FLUSH_BUDGET_SECONDS,
    limit: int = 10,
) -> tuple[int, int]:
    """Opportunistically push queued unsynced runs within a wall-clock budget.

    Never raises and never exposes API keys in errors (#241).
    Returns `(synced_count, failed_count)`.

    Only retries runs whose push was already attempted and failed
    (`sync_attempts > 0`). Runs recorded before `secfoo cloud login`, or while
    logged out, stay local until the user runs `secfoo cloud sync` explicitly.
    Each request's socket timeout is capped by the remaining budget, so a hung
    portal can't stall the caller for the full REQUEST_TIMEOUT_SECONDS.
    """
    try:
        config = load_cloud_config()
    except CloudError:
        return 0, 0
    if config is None:
        return 0, 0

    deadline = time.monotonic() + max(0.05, time_budget_seconds)
    synced = 0
    failed = 0
    for run in repo.list_unsynced_runs(
        limit=limit, include_outcomes=True, respect_backoff=True, attempted_only=True
    ):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sync_run(repo, run.run_uuid, config, timeout=remaining)
            synced += 1
        except Exception as exc:  # noqa: BLE001 -- outbox must never fail caller
            failed += 1
            repo.record_sync_failure(run.run_uuid, redact_key_text(str(exc)))
    return synced, failed
