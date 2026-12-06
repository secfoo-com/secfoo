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
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from secfoo.config import CLOUD_CONFIG_PATH, STORE_DIR, write_private_text
from secfoo.egress import PORTAL_HOST, EgressError, require_origin
from secfoo.storage.models import AssessmentRecord, RunRecord
from secfoo.storage.repository import RunRepository

DEFAULT_PORTAL_URL = "https://app.secfoo.com"
REQUEST_TIMEOUT_SECONDS = 15
CAPABILITY_RUN_OUTCOMES = "run_outcomes_v1"

# Portal keys are `sfc_ingest_` or `sfc_view_` plus url-safe token material.
# Sync may use only the ingest form.
# A view key logs into the browser and must never upload a report.
_INGEST_KEY_RE = re.compile(r"^sfc_ingest_[A-Za-z0-9_-]+$")
_VIEW_KEY_RE = re.compile(r"^sfc_view_[A-Za-z0-9_-]+$")
_ANY_KEY_RE = re.compile(r"sfc_(?:ingest|view)_[A-Za-z0-9_-]+")


class CloudError(RuntimeError):
    pass


class CapabilityUnsupportedError(CloudError):
    """Raised when attempting to push a non-success run to a portal without `run_outcomes_v1`."""


@dataclass(frozen=True)
class CloudConfig:
    api_key: str
    portal_url: str = DEFAULT_PORTAL_URL


@dataclass(frozen=True)
class OutboxFlushSummary:
    attempted: int
    synced: int
    failed: int
    state: str  # synced | queued | local_only | refused
    error: str | None = None


def redact_secret(text: str, secret: str | None = None) -> str:
    """Scrub portal API keys from user-facing messages and stored sync errors (#241)."""
    out = str(text or "")
    if secret:
        out = out.replace(secret, "[REDACTED_KEY]")
    return _ANY_KEY_RE.sub("[REDACTED_KEY]", out)


def sanitize_trigger(trigger: dict[str, Any] | None) -> dict[str, Any]:
    """Build strictly scoped `trigger` provenance dict, dropping any hook payload secrets."""
    raw = trigger if isinstance(trigger, dict) else {}
    return {
        "source": raw.get("source") or "cli",
        "host": raw.get("host"),
        "host_version": raw.get("host_version"),
        "recipe": raw.get("recipe"),
        "recipe_version": raw.get("recipe_version"),
        "event": raw.get("event") or ("manual" if (raw.get("source") or "cli") == "cli" else None),
        "mode": raw.get("mode"),
        "decision": raw.get("decision") or "none",
        "session_ref": raw.get("session_ref"),
    }


def hash_session_ref(session_id: str | None, *, salt_path: Path | None = None) -> str | None:
    """Return salted SHA-256 of host session ID so raw session IDs never leave the machine (#241)."""
    clean = (session_id or "").strip()
    if not clean:
        return None
    target = salt_path or (STORE_DIR / "install_salt")
    try:
        if target.is_file():
            salt = target.read_text(encoding="utf-8").strip()
        else:
            salt = ""
        if not salt:
            salt = secrets.token_hex(32)
            write_private_text(target, salt + "\n")
    except OSError:
        salt = "ephemeral"
    return hashlib.sha256(f"{salt}:{clean}".encode()).hexdigest()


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


def _env_credentials() -> tuple[str | None, str]:
    """Read cloud credentials from env with one unified precedence order (#241).

    Key order: `SECFOO_API_KEY` -> `SECFOO_API_KEY_FILE` -> `SECFOO_CLOUD_API_KEY` (alias).
    Portal order: `SECFOO_SERVER` -> `SECFOO_CLOUD_PORTAL_URL` (alias) -> `DEFAULT_PORTAL_URL`.
    """
    key = (os.environ.get("SECFOO_API_KEY") or "").strip() or None
    if key is None:
        key_file = (os.environ.get("SECFOO_API_KEY_FILE") or "").strip()
        if key_file:
            try:
                key = Path(key_file).expanduser().read_text(encoding="utf-8").strip() or None
            except OSError as exc:
                raise CloudError(f"Could not read SECFOO_API_KEY_FILE: {exc}") from exc
    if key is None:
        key = (os.environ.get("SECFOO_CLOUD_API_KEY") or "").strip() or None
    portal = (
        (os.environ.get("SECFOO_SERVER") or "").strip()
        or (os.environ.get("SECFOO_CLOUD_PORTAL_URL") or "").strip()
        or DEFAULT_PORTAL_URL
    )
    return key, portal


def load_cloud_config(path: Path | None = None) -> CloudConfig | None:
    """Returns None if no cloud config exists yet (cloud sync is entirely
    optional/additive) -- callers treat that as "not logged in", not an
    error.

    When `path` is omitted, env vars (`SECFOO_API_KEY`, `SECFOO_API_KEY_FILE`, or
    `SECFOO_CLOUD_API_KEY` alias, plus optional `SECFOO_SERVER` /
    `SECFOO_CLOUD_PORTAL_URL`) take precedence over `~/.secfoo/cloud.toml` so
    CLI runs, `runner.py`, and `secfoo mcp serve` share one config source.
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
    try:
        raw_key, raw_url = _env_credentials()
    except CloudError:
        raw_key, raw_url = None, DEFAULT_PORTAL_URL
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
        effective_timeout = REQUEST_TIMEOUT_SECONDS if timeout is None else max(0.1, float(timeout))
        with urllib.request.urlopen(request, timeout=effective_timeout) as response:  # nosec B310 -- user-configured portal URL, same trust as MCP settings
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = redact_secret(exc.read().decode("utf-8", errors="replace"), api_key)
        raise CloudError(f"Portal returned {exc.code}: {detail or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise CloudError(f"Could not reach the portal: {redact_secret(str(exc.reason), api_key)}") from exc
    except TimeoutError as exc:
        raise CloudError("Could not reach the portal: timed out") from exc
    except OSError as exc:
        raise CloudError(f"Could not reach the portal: {redact_secret(str(exc), api_key)}") from exc


def whoami(config: CloudConfig, *, timeout: float | None = None) -> dict:
    """Validates a key against the portal -- used interactively by
    `secfoo cloud login`/`status`, where a failure should be reported to
    the user, unlike push_run's silent-failure contract.
    """
    return _request(
        f"{config.portal_url.rstrip('/')}/api/v1/whoami",
        api_key=config.api_key,
        timeout=timeout,
    )


def portal_supports_all_outcomes(identity: dict[str, Any] | None) -> bool:
    caps = (identity or {}).get("capabilities")
    return isinstance(caps, list) and CAPABILITY_RUN_OUTCOMES in caps


def push_run(
    config: CloudConfig,
    *,
    run: RunRecord,
    project_identifier: str,
    project_kind: str,
    report_markdown: str,
    assessment: AssessmentRecord | None = None,
    identity: dict[str, Any] | None = None,
    timeout: float | None = None,
) -> None:
    """Pushes one completed run to the portal. Raises CloudError on any
    failure -- callers that must never fail the local run over this
    (runner.py's auto-push hook) catch it; `secfoo cloud sync`, run
    interactively, lets it surface per-run instead.

    Non-success outcomes are pushed only when `/api/v1/whoami` advertises the
    `run_outcomes_v1` capability (#241); otherwise only `success` runs push.
    """
    api_key = _require_ingest_key(config.api_key)
    confirmed = CloudConfig(api_key=api_key, portal_url=config.portal_url)
    resolved_identity = identity if identity is not None else whoami(confirmed, timeout=timeout)
    if resolved_identity.get("scope") != "ingest":
        raise CloudError(
            "Sync refused: the portal did not accept this key as an ingest key. "
            "The report was not uploaded."
        )
    if run.status != "success" and not portal_supports_all_outcomes(resolved_identity):
        raise CapabilityUnsupportedError(
            f"Portal does not advertise {CAPABILITY_RUN_OUTCOMES}; non-success run {run.run_uuid} kept local."
        )

    payload = {
        "client_run_uuid": run.run_uuid,
        "project": {
            "identifier": project_identifier,
            "display_name": run.project_display_name or project_identifier,
            "kind": project_kind,
        },
        "run": {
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
        },
        "trigger": sanitize_trigger(run.trigger),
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
    _request(
        f"{confirmed.portal_url.rstrip('/')}/api/v1/runs",
        api_key=api_key,
        payload=payload,
        timeout=timeout,
    )


def _cli_version() -> str:
    from secfoo.__about__ import __version__

    return __version__


def compute_next_retry_at(attempts: int) -> str:
    """Exponential backoff (30s, 60s, ..., capped at 1h) for outbox retries."""
    delay = min(3600, 30 * (2 ** min(max(attempts, 0), 8)))
    return (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()


def sync_run(
    repo: RunRepository,
    run_uuid: str,
    config: CloudConfig,
    *,
    identity: dict[str, Any] | None = None,
    timeout: float | None = None,
) -> None:
    """Pushes one already-completed local run to the portal and marks it
    synced on success. Raises CloudError (from push_run) or ValueError (if
    the run/project can't be found locally).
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

    try:
        push_run(
            config,
            run=run,
            project_identifier=project.identifier,
            project_kind=project.kind,
            report_markdown=report_markdown,
            assessment=assessment,
            identity=identity,
            timeout=timeout,
        )
    except CapabilityUnsupportedError:
        raise
    except CloudError as exc:
        repo.record_sync_failure(
            run_uuid,
            error=redact_secret(str(exc), config.api_key),
            next_sync_at=compute_next_retry_at(run.sync_attempts),
        )
        raise
    repo.mark_run_synced(run_uuid)


def flush_outbox(
    repo: RunRepository,
    *,
    time_budget_seconds: float = 2.0,
    max_runs: int = 10,
) -> OutboxFlushSummary:
    """Opportunistically push ready queued runs within `time_budget_seconds`.

    Skips without touching the network when nothing is queued, and never raises (#241).
    """
    try:
        config = load_cloud_config()
    except CloudError as exc:
        return OutboxFlushSummary(
            attempted=0, synced=0, failed=0, state="refused", error=redact_secret(str(exc))
        )
    if config is None:
        return OutboxFlushSummary(attempted=0, synced=0, failed=0, state="local_only")

    candidate_runs = repo.list_unsynced_runs(
        limit=max_runs,
        include_all_outcomes=True,
        respect_backoff=True,
    )
    if not candidate_runs:
        return OutboxFlushSummary(attempted=0, synced=0, failed=0, state="synced")

    deadline = time.monotonic() + max(0.2, float(time_budget_seconds))
    try:
        identity = whoami(config, timeout=max(0.2, deadline - time.monotonic()))
    except CloudError as exc:
        return OutboxFlushSummary(
            attempted=0,
            synced=0,
            failed=0,
            state="queued",
            error=redact_secret(str(exc), config.api_key),
        )
    if identity.get("scope") != "ingest":
        return OutboxFlushSummary(
            attempted=0,
            synced=0,
            failed=0,
            state="refused",
            error="Sync refused: key scope is not ingest.",
        )

    supports_all = portal_supports_all_outcomes(identity)
    runs = (
        candidate_runs
        if supports_all
        else repo.list_unsynced_runs(limit=max_runs, include_all_outcomes=False, respect_backoff=True)
    )
    attempted = 0
    synced = 0
    failed = 0
    last_err: str | None = None
    for run in runs:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempted += 1
        try:
            sync_run(repo, run.run_uuid, config, identity=identity, timeout=remaining)
            synced += 1
        except CapabilityUnsupportedError:
            continue
        except (CloudError, ValueError) as exc:
            failed += 1
            last_err = redact_secret(str(exc), config.api_key)
    state = "queued" if failed > 0 else "synced"
    return OutboxFlushSummary(attempted=attempted, synced=synced, failed=failed, state=state, error=last_err)
