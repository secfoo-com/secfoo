"""Findings baseline read/write/expiry/pruning helpers (#109)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path


class BaselineError(ValueError):
    """Raised when a baseline file or expiry argument is missing or invalid."""


@dataclass(frozen=True)
class BaselineEntry:
    fingerprint: str
    skill: str
    severity: str
    title: str
    reason: str | None = None
    expires: str | None = None

    def is_expired(self, *, today: date | None = None) -> bool:
        if not self.expires:
            return False
        ref_day = today or datetime.now(timezone.utc).date()
        return date.fromisoformat(self.expires) < ref_day

    def as_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "fingerprint": self.fingerprint,
            "skill": self.skill,
            "severity": self.severity,
            "title": self.title,
        }
        if self.reason:
            data["reason"] = self.reason
        if self.expires:
            data["expires"] = self.expires
        return data


@dataclass(frozen=True)
class BaselineFile:
    version: int
    generated_at: str
    entries: list[BaselineEntry]

    def as_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "generated_at": self.generated_at,
            "entries": [entry.as_dict() for entry in self.entries],
        }


def validate_expires(expires: str | None) -> str | None:
    if expires is None:
        return None
    cleaned = expires.strip()
    if not cleaned:
        return None
    try:
        parsed = date.fromisoformat(cleaned)
    except ValueError as exc:
        raise BaselineError(f"Invalid --expires date {expires!r}: expected YYYY-MM-DD.") from exc
    return parsed.isoformat()


def write_baseline(
    path: Path,
    open_findings: list[dict],
    *,
    reason: str | None = None,
    expires: str | None = None,
) -> BaselineFile:
    """Write every open finding's identity to `path` as JSON."""
    norm_expires = validate_expires(expires)
    clean_reason = (reason or "").strip() or None
    entries: list[BaselineEntry] = []
    seen_fps: set[str] = set()
    for item in open_findings:
        fp = str(item.get("fingerprint") or "").strip()
        if not fp or fp in seen_fps:
            continue
        seen_fps.add(fp)
        entries.append(
            BaselineEntry(
                fingerprint=fp,
                skill=str(item.get("skill") or item.get("skill_id") or ""),
                severity=str(item.get("severity") or "").lower(),
                title=str(item.get("title") or ""),
                reason=clean_reason,
                expires=norm_expires,
            )
        )
    entries.sort(key=lambda e: (e.skill, e.severity, e.fingerprint))
    baseline = BaselineFile(
        version=1,
        generated_at=datetime.now(timezone.utc).isoformat(),
        entries=entries,
    )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(baseline.as_dict(), indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"Unable to write baseline file {path}: {exc}") from exc
    return baseline


def load_baseline(
    path: Path, *, today: date | None = None
) -> tuple[BaselineFile, dict[str, BaselineEntry], list[BaselineEntry]]:
    """Load `path` and partition entries into active (by fingerprint) and expired."""
    if not path.exists() or not path.is_file():
        raise BaselineError(f"Baseline file does not exist: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise BaselineError(f"Invalid baseline file {path}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise BaselineError(f"Invalid baseline file {path}: expected object with 'entries' list.")

    entries: list[BaselineEntry] = []
    active: dict[str, BaselineEntry] = {}
    expired: list[BaselineEntry] = []
    for raw in payload["entries"]:
        if not isinstance(raw, dict):
            raise BaselineError(f"Invalid baseline entry in {path}: expected object.")
        fp = str(raw.get("fingerprint") or "").strip()
        if not fp:
            raise BaselineError(f"Invalid baseline entry in {path}: missing 'fingerprint'.")
        exp_raw = raw.get("expires")
        exp = validate_expires(str(exp_raw)) if exp_raw is not None else None
        entry = BaselineEntry(
            fingerprint=fp,
            skill=str(raw.get("skill") or raw.get("skill_id") or ""),
            severity=str(raw.get("severity") or ""),
            title=str(raw.get("title") or ""),
            reason=str(raw.get("reason")).strip() if raw.get("reason") else None,
            expires=exp,
        )
        entries.append(entry)
        if entry.is_expired(today=today):
            expired.append(entry)
        else:
            active[fp] = entry

    try:
        version = int(payload.get("version") or 1)
    except (TypeError, ValueError, OverflowError) as exc:
        raise BaselineError(f"Invalid baseline file {path}: 'version' must be an integer.") from exc
    baseline = BaselineFile(
        version=version,
        generated_at=str(payload.get("generated_at") or ""),
        entries=entries,
    )
    return baseline, active, expired


def check_baseline(
    baseline: BaselineFile, all_findings: list[dict], *, today: date | None = None
) -> dict[str, object]:
    """Compare baseline entries against stored findings to surface stale/closed/expired entries."""
    by_fp: dict[str, dict] = {}
    for row in all_findings:
        fp = str(row.get("fingerprint") or "").strip()
        if not fp:
            continue
        # Prefer 'open' if multiple projects carry the same fingerprint
        if fp not in by_fp or row.get("status") == "open":
            by_fp[fp] = row

    stale_closed: list[dict[str, object]] = []
    expired_entries: list[dict[str, object]] = []
    active_count = 0
    for entry in baseline.entries:
        rec = by_fp.get(entry.fingerprint)
        is_closed = rec is None or rec.get("status") != "open"
        is_exp = entry.is_expired(today=today)
        if is_closed:
            stale_closed.append(
                {
                    **entry.as_dict(),
                    "reason_stale": "closed" if rec is not None else "missing",
                }
            )
        if is_exp:
            expired_entries.append(entry.as_dict())
        if not is_closed and not is_exp:
            active_count += 1

    return {
        "total": len(baseline.entries),
        "active": active_count,
        "stale_closed": stale_closed,
        "expired": expired_entries,
    }
