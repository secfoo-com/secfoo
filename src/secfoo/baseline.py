"""Findings baseline (#109): a small, human-editable JSON file that records
known findings by fingerprint.

A baseline never deletes or hides a finding: it only changes what the
``--fail-on`` gate counts. Exports still carry every finding, with the
baseline reason/expiry attached and a SARIF ``baselineState``. Expired
entries stop suppressing the gate and are reported on every run.

File shape (entries can be edited by hand -- unknown keys are preserved on
re-serialisation only when rewriting through this module)::

    {"version": 1, "created_at": "...", "entries": [
      {"fingerprint": "...", "skill": "sast", "severity": "high",
       "title": "...", "reason": "triaged by @alice", "expires": "2026-12-31"}]}
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from secfoo import storage
from secfoo.storage.repository import RunRepository


class BaselineError(ValueError):
    """The baseline file is missing, malformed, or has an invalid entry."""


@dataclass(frozen=True)
class BaselineEntry:
    fingerprint: str
    skill: str = ""
    severity: str = ""
    title: str = ""
    reason: str | None = None
    expires: str | None = None

    def is_expired(self, today: date | None = None) -> bool:
        if not self.expires:
            return False
        try:
            expiry = date.fromisoformat(self.expires)
        except ValueError:
            # An invalid date must not silently suppress a gate forever.
            return True
        return expiry < (today or date.today())

    def as_dict(self) -> dict:
        return {key: value for key, value in asdict(self).items() if value not in (None, "")}


@dataclass
class Baseline:
    entries: dict[str, BaselineEntry] = field(default_factory=dict)
    created_at: str | None = None

    @classmethod
    def load(cls, path: Path | str) -> Baseline:
        file_path = Path(path)
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise BaselineError(f"Cannot read baseline {file_path}: {exc}") from None
        except json.JSONDecodeError as exc:
            raise BaselineError(f"Invalid JSON in baseline {file_path}: {exc}") from None
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise BaselineError(f"Baseline {file_path} needs an 'entries' list")
        entries: dict[str, BaselineEntry] = {}
        for item in data["entries"]:
            if not isinstance(item, dict) or not str(item.get("fingerprint") or "").strip():
                raise BaselineError(f"Baseline {file_path} has an entry without a fingerprint")
            entry = BaselineEntry(
                fingerprint=str(item["fingerprint"]).strip(),
                skill=str(item.get("skill") or ""),
                severity=str(item.get("severity") or ""),
                title=str(item.get("title") or ""),
                reason=str(item["reason"]) if item.get("reason") else None,
                expires=str(item["expires"]) if item.get("expires") else None,
            )
            if entry.expires:
                try:
                    date.fromisoformat(entry.expires)
                except ValueError:
                    raise BaselineError(
                        f"Baseline {file_path}: expires on {entry.fingerprint[:10]} must be YYYY-MM-DD"
                    ) from None
            entries[entry.fingerprint] = entry
        return cls(entries=entries, created_at=data.get("created_at"))

    def write(self, path: Path | str) -> None:
        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "version": 1,
            "created_at": self.created_at or datetime.now(timezone.utc).isoformat(),
            "entries": [entry.as_dict() for entry in sorted(self.entries.values(), key=lambda e: e.fingerprint)],
        }
        file_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

    def active(self, today: date | None = None) -> dict[str, BaselineEntry]:
        return {fp: entry for fp, entry in self.entries.items() if not entry.is_expired(today)}

    def expired(self, today: date | None = None) -> list[BaselineEntry]:
        return [entry for entry in self.entries.values() if entry.is_expired(today)]

    def matches(self, fingerprint: str | None, today: date | None = None) -> BaselineEntry | None:
        return self.active(today).get(fingerprint) if fingerprint else None


def title_for_row(skill_id: str, row: dict) -> str:
    """Stable, human-readable title for a finding row from any skill."""
    return str(
        row.get("title")
        or row.get("issue")
        or row.get("secret_type")
        or row.get("package")
        or row.get("cwe")
        or "Finding"
    )


def entries_from_rows(rows, *, reason: str | None = None, expires: str | None = None) -> list[BaselineEntry]:
    """Build baseline entries from ``list_structured_findings`` tuples.

    Only open findings are written: a closed one does not need acknowledging.
    Existing entries are kept as-is so a user's hand-edited reason/expiry
    survives a later rewrite with no flags.
    """
    if expires:
        try:
            date.fromisoformat(expires)
        except ValueError:
            raise BaselineError(f"--expires must be YYYY-MM-DD, got {expires!r}") from None
    entries = []
    for skill_id, row in rows:
        if row.get("status") != "open":
            continue
        entries.append(
            BaselineEntry(
                fingerprint=str(row["fingerprint"]),
                skill=skill_id,
                severity=str(row.get("severity") or ""),
                title=title_for_row(skill_id, row),
                reason=reason,
                expires=expires,
            )
        )
    return entries


def stale_entries(repo: RunRepository, baseline: Baseline) -> list[tuple[BaselineEntry, str]]:
    """``(entry, state)`` pairs for entries whose finding is closed or gone.

    ``baseline check`` reports these so the file can be pruned; a stale
    entry is harmless (it suppresses nothing, since the finding is closed).
    """
    known: dict[str, str] = {}
    for _skill_id, row in repo.list_structured_findings(status=None):
        known[str(row["fingerprint"])] = str(row.get("status") or "open")
    result = []
    for entry in sorted(baseline.entries.values(), key=lambda e: e.fingerprint):
        state = known.get(entry.fingerprint)
        if state == "closed":
            result.append((entry, "closed"))
        elif state is None:
            result.append((entry, "missing"))
    return result
