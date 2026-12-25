from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from secfoo.config import DB_PATH, ensure_store_dirs
from secfoo.package_versions import is_exact_version
from secfoo.report.markdown import read_stored_report

if TYPE_CHECKING:
    from typing_extensions import Self

logger = logging.getLogger(__name__)

# Lets a host process that serves multiple SQLite files (the multi-tenant
# portal, one file per tenant) select which file `RunRepository()` opens
# without a caller having to pass db_path explicitly -- every route in
# web/routes/*.py calls `RunRepository()` with no arguments, so a portal
# request handler sets this once via `use_db_path()` before the route runs
# and every unmodified route/dashboard-builder call picks it up. A plain
# module-level variable would NOT be safe here: concurrent requests for
# different tenants would race on the same mutable global. A ContextVar is
# scoped per request/task, not per process.
_default_db_path: ContextVar[Path | None] = ContextVar("secfoo_default_db_path", default=None)


@contextmanager
def use_db_path(path: Path):
    """Makes `RunRepository()` (no explicit db_path) resolve to `path` for
    the duration of this context -- for a multi-tenant host to scope an
    incoming request to one tenant's database file. Local single-tenant use
    (the CLI, `secfoo serve`) never calls this; `RunRepository()` falls
    back to the process-wide `DB_PATH` exactly as before.
    """
    token = _default_db_path.set(path)
    try:
        yield
    finally:
        _default_db_path.reset(token)
from secfoo.report.generic import extract_generic_report
from secfoo.report.sast import _normalize_path, locations_json, parse_locations
from secfoo.report.severity import SeverityCounts, extract_overall_risk_rating
from secfoo.storage.models import (
    AssessmentRecord,
    AttachmentRecord,
    ContextSourceRecord,
    CostRow,
    ExceptionRecord,
    GenericFindingRecord,
    OsvLookupRecord,
    PostBuildFindingRecord,
    ProjectRecord,
    RunRecord,
    SastFindingRecord,
    ScaFindingRecord,
    SecretFindingRecord,
    ThreatAcceptanceRecord,
)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
SCHEMA_INDEXES_PATH = Path(__file__).parent / "schema_indexes.sql"

# Columns added to `runs` after its original release. schema.sql's
# `CREATE TABLE IF NOT EXISTS` already includes these for a fresh install,
# but does nothing for a pre-existing ~/.secfoo/secfoo.db -- this migration
# adds them there too, idempotently, so upgrading never requires wiping a
# user's local store.
_RUNS_MIGRATIONS = {
    "model": "ALTER TABLE runs ADD COLUMN model TEXT",
    "assessment_id": "ALTER TABLE runs ADD COLUMN assessment_id INTEGER REFERENCES assessments(id)",
    "critical_count": "ALTER TABLE runs ADD COLUMN critical_count INTEGER NOT NULL DEFAULT 0",
    "high_count": "ALTER TABLE runs ADD COLUMN high_count INTEGER NOT NULL DEFAULT 0",
    "medium_count": "ALTER TABLE runs ADD COLUMN medium_count INTEGER NOT NULL DEFAULT 0",
    "low_count": "ALTER TABLE runs ADD COLUMN low_count INTEGER NOT NULL DEFAULT 0",
    "info_count": "ALTER TABLE runs ADD COLUMN info_count INTEGER NOT NULL DEFAULT 0",
    # Set once this run has been pushed to the enterprise portal (secfoo
    # cloud) -- NULL means never synced, or synced before this column
    # existed on an upgraded local store (re-synced harmlessly by `secfoo
    # cloud sync`, since ingestion is idempotent on the server side).
    "cloud_synced_at": "ALTER TABLE runs ADD COLUMN cloud_synced_at TEXT",
    "input_tokens": "ALTER TABLE runs ADD COLUMN input_tokens INTEGER",
    "output_tokens": "ALTER TABLE runs ADD COLUMN output_tokens INTEGER",
    "cost_usd": "ALTER TABLE runs ADD COLUMN cost_usd REAL",
    # Memory Bank: git HEAD SHA at scan time; foundation for incremental diff-based rescans.
    "target_commit": "ALTER TABLE runs ADD COLUMN target_commit TEXT",
    "memory_enabled": "ALTER TABLE runs ADD COLUMN memory_enabled INTEGER",
    # Memory Bank: JSON list of paths an incremental scan covered; NULL = full scan.
    "scan_scope": "ALTER TABLE runs ADD COLUMN scan_scope TEXT",
    # #79: skill version / builtin-or-user / hash of the definition file.
    "skill_version": "ALTER TABLE runs ADD COLUMN skill_version INTEGER",
    "skill_source": "ALTER TABLE runs ADD COLUMN skill_source TEXT",
    "skill_sha256": "ALTER TABLE runs ADD COLUMN skill_sha256 TEXT",
    # #131: stored so the Responsible AI badge doesn't re-read report files.
    "overall_rating": "ALTER TABLE runs ADD COLUMN overall_rating TEXT",
    # #241: trigger provenance + outbox retry metadata
    "trigger_json": "ALTER TABLE runs ADD COLUMN trigger_json TEXT",
    "sync_attempts": "ALTER TABLE runs ADD COLUMN sync_attempts INTEGER NOT NULL DEFAULT 0",
    "last_sync_error": "ALTER TABLE runs ADD COLUMN last_sync_error TEXT",
    "next_sync_at": "ALTER TABLE runs ADD COLUMN next_sync_at TEXT",
}

_ASSESSMENTS_MIGRATIONS = {
    "assessment_uuid": "ALTER TABLE assessments ADD COLUMN assessment_uuid TEXT",
}

_SAST_FINDINGS_MIGRATIONS = {
    "code_region_hash": "ALTER TABLE sast_findings ADD COLUMN code_region_hash TEXT",
    "language": "ALTER TABLE sast_findings ADD COLUMN language TEXT",
    "framework": "ALTER TABLE sast_findings ADD COLUMN framework TEXT",
    "construct": "ALTER TABLE sast_findings ADD COLUMN construct TEXT",
    # Reviewer sign-off (dashboard Confirm / False positive / Accept risk).
    # Stored on the finding row so a sign-off survives the finding being
    # re-seen by later runs -- the upsert never touches these columns.
    "review_status": "ALTER TABLE sast_findings ADD COLUMN review_status TEXT",
    "review_note": "ALTER TABLE sast_findings ADD COLUMN review_note TEXT",
    "reviewed_by": "ALTER TABLE sast_findings ADD COLUMN reviewed_by TEXT",
    "reviewed_at": "ALTER TABLE sast_findings ADD COLUMN reviewed_at TEXT",
    # #112: every site of a multi-location finding; back-filled from
    # location_file/location_line by _backfill_locations.
    "locations": "ALTER TABLE sast_findings ADD COLUMN locations TEXT",
}

_SECRET_FINDINGS_MIGRATIONS = {
    "locations": "ALTER TABLE secret_findings ADD COLUMN locations TEXT",
}

_RUNTIME_SESSIONS_MIGRATIONS = {
    "routes_seen_json": "ALTER TABLE runtime_sessions ADD COLUMN routes_seen_json TEXT",
}

SAST_REVIEW_STATUSES = ("confirmed", "false_positive", "accepted_risk")

# Skill id -> its per-finding lifecycle table. Every one of these tables
# shares the open/closed + first/last-seen columns, which is what lets
# close_stale_findings and list_structured_findings serve all three.
_FINDINGS_TABLES = {"sast": "sast_findings", "sca-reachability": "sca_findings", "secret-scanning": "secret_findings"}
# Built-in skills whose outputs are managed by dedicated dashboards/tables
# rather than `generic_findings`. Any other skill (including `prompt-review`,
# `deployment-readiness`, and user-defined custom skills) uses `generic_findings`
# unless its definition sets `output:` to one of these specialized pipelines.
SPECIALIZED_FINDINGS_OUTPUTS = frozenset(
    {
        "sast",
        "sca-reachability",
        "secret-scanning",
        "security-architecture-review",
        "threat-modeling",
        "responsible-ai-compliance",
        "third-party-risk-assessment",
    }
)
# Findings tables with a location_file column, i.e. ones an incremental
# scan's file scope can be applied to (see close_stale_findings).
_FILE_SCOPED_TABLES = frozenset({"sast_findings", "secret_findings"})
_ASSESSMENT_UPDATE_FIELDS = {
    "assessment_type", "status", "application_id", "sar_number", "reviewer", "review_date", "notes",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _like_pattern(needle: str) -> str:
    """Build a case-insensitive `LIKE` pattern for a literal user search term.

    `%`, `_` and the escape character itself are escaped so a search for
    "50%" matches the literal text instead of acting as a wildcard.
    """
    escaped = needle.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# The skill's rubric (skills/definitions/responsible-ai-compliance.md) rates a
# system High / Medium / Low; the dashboard shows that as a risk tier. Each
# tier must map to its own badge: a Low-rated demo app and a Medium-rated
# eligibility system are not the same "moderate" risk, and an unparsable
# rating is "not rated", never a tier.
RESPONSIBLE_AI_RISK_BY_RATING = {
    "critical": "high-risk",
    "high": "high-risk",
    "medium": "moderate",
    "low": "low-risk",
}


# RunRepository setup retries these on a fresh connection (see __init__).
_TRANSIENT_OPEN_ERRORS = ("database is locked", "database schema has changed")
_OPEN_RETRY_SECONDS = 10.0


class RunRepository:
    def __init__(self, db_path: Path | None = None) -> None:
        ensure_store_dirs()
        self.db_path = db_path or _default_db_path.get() or DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # Several skills open the store at once in their own threads. On a
        # new or pre-WAL database two setup steps can fail without waiting
        # for busy_timeout: switching to WAL needs an exclusive lock that
        # SQLite does not wait for ("database is locked"), and statements
        # can lose the race against another connection creating the tables
        # ("database schema has changed"). Every setup step is idempotent,
        # so setup is retried on a fresh connection until a deadline.
        deadline = time.monotonic() + _OPEN_RETRY_SECONDS
        while True:
            self._conn = sqlite3.connect(self.db_path)
            try:
                self._set_up()
                return
            except sqlite3.OperationalError as exc:
                self._conn.close()
                transient = any(message in str(exc) for message in _TRANSIENT_OPEN_ERRORS)
                if not transient or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def _set_up(self) -> None:
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        # Skills run concurrently in separate threads, each with its own
        # connection to this same file; a busy_timeout makes a writer wait
        # for a lock instead of immediately raising "database is locked".
        self._conn.execute("PRAGMA busy_timeout = 5000")
        # WAL lets readers (secfoo serve, or the portal serving a tenant's
        # dashboard) proceed without blocking on a concurrent writer (a
        # run in progress) -- readers otherwise wait behind the default
        # rollback-journal's writer lock. Requires local disk, not
        # NFS/EFS-backed storage, for the portal host. The mode persists in
        # the file, so only the first open ever switches it.
        self._conn.execute("PRAGMA journal_mode = WAL").fetchone()
        self._conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        self._conn.commit()
        self._migrate()
        self._conn.executescript(SCHEMA_INDEXES_PATH.read_text(encoding="utf-8"))
        self._conn.commit()

    def _migrate(self) -> None:
        existing = {row["name"] for row in self._conn.execute("PRAGMA table_info(runs)").fetchall()}
        for column, ddl in _RUNS_MIGRATIONS.items():
            if column not in existing:
                self._add_column(ddl)
        existing_assessment_cols = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(assessments)").fetchall()
        }
        for column, ddl in _ASSESSMENTS_MIGRATIONS.items():
            if column not in existing_assessment_cols:
                self._add_column(ddl)
        existing_sast_cols = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(sast_findings)").fetchall()
        }
        for column, ddl in _SAST_FINDINGS_MIGRATIONS.items():
            if column not in existing_sast_cols:
                self._add_column(ddl)
        existing_secret_cols = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(secret_findings)").fetchall()
        }
        for column, ddl in _SECRET_FINDINGS_MIGRATIONS.items():
            if column not in existing_secret_cols:
                self._add_column(ddl)
        existing_session_cols = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(runtime_sessions)").fetchall()
        }
        for column, ddl in _RUNTIME_SESSIONS_MIGRATIONS.items():
            if column not in existing_session_cols:
                self._add_column(ddl)
        self._conn.commit()
        self._backfill_locations()
        self._backfill_responsible_ai_ratings()
        self._backfill_generic_findings()
        self._migrate_attachment_kind_check()
        self._migrate_runs_status_check()

    def _backfill_responsible_ai_ratings(self) -> None:
        """One-time upgrade for Responsible AI runs from before #131: read
        their stored report ONCE and copy the parsed rating into the new
        column. Later reads never touch the file. Runs whose report is
        missing or has no rating get an empty string ("checked, no rating")
        rather than NULL, so a later open does not re-read that report.
        """
        rows = self._conn.execute(
            "SELECT id, report_path FROM runs WHERE skill_id = 'responsible-ai-compliance' "
            "AND status = 'success' AND overall_rating IS NULL AND report_path IS NOT NULL"
        ).fetchall()
        for row in rows:
            text = read_stored_report(row["report_path"])
            try:
                rating = extract_overall_risk_rating(text) if text else None
            except Exception:  # noqa: BLE001 -- a malformed stored report is not a migration failure
                rating = None
            self._conn.execute(
                "UPDATE runs SET overall_rating = ? WHERE id = ? AND overall_rating IS NULL",
                (rating or "", row["id"]),
            )
        self._conn.commit()

    def _backfill_locations(self) -> None:
        """Re-derives `locations` for rows stored before #112. Those rows
        hold the register cell as it was parsed then: a multi-site or ranged
        cell ("server.js:78-102, app/routes/session.js:116") is the whole of
        location_file with no line. Such a row also gets location_file/
        location_line set to its first site, so the dashboard and the
        incremental-scan file scope see a real path; the fingerprint is left
        alone (runner.py rekeys it when the finding is seen again). Only
        NULL rows are touched, so this is a no-op once done."""
        for table in sorted(_FILE_SCOPED_TABLES):
            rows = self._conn.execute(
                f"SELECT id, location_file, location_line FROM {table} WHERE locations IS NULL"  # nosec B608 -- table from a fixed set
            ).fetchall()
            for row in rows:
                cell = row["location_file"] or ""
                if row["location_line"]:
                    cell += f":{row['location_line']}"
                sites = parse_locations(cell)
                first_file, first_line = (sites[0].path, sites[0].start_line) if sites else (
                    row["location_file"], row["location_line"])
                self._conn.execute(
                    f"UPDATE {table} SET locations = ?, location_file = ?, location_line = ? "  # nosec B608 -- table from a fixed set
                    "WHERE id = ? AND locations IS NULL",
                    (locations_json(cell), first_file, first_line, row["id"]),
                )
        self._conn.commit()

    def _backfill_generic_findings(self) -> None:
        """One-time migration (#92): replays existing successful generic runs in
        chronological order so upgrading an existing DB populates
        `generic_findings` with accurate open/closed state."""
        already = self._conn.execute(
            "SELECT 1 FROM schema_migrations WHERE key = 'generic_findings_backfill_v1'"
        ).fetchone()
        if already is not None:
            return
        rows = self._conn.execute(
            "SELECT id, project_id, skill_id, report_path, finished_at, started_at FROM runs "
            "WHERE status = 'success' AND report_path IS NOT NULL "
            "ORDER BY started_at ASC, id ASC"
        ).fetchall()
        for row in rows:
            skill_id = row["skill_id"]
            if skill_id in SPECIALIZED_FINDINGS_OUTPUTS:
                continue
            try:
                text = read_stored_report(row["report_path"])
            except (OSError, ValueError) as exc:
                logging.getLogger(__name__).debug("Skipping unreadable report %s: %s", row["report_path"], exc)
                continue
            if not text:
                continue
            extraction = extract_generic_report(text, skill_id=skill_id)
            if not extraction.contract_valid and not extraction.findings:
                continue
            seen_at = row["finished_at"] or row["started_at"] or _now()
            seen_fps: list[str] = []
            for item in extraction.findings:
                fp = item["fingerprint"]
                seen_fps.append(fp)
                self.upsert_generic_finding(
                    project_id=row["project_id"],
                    skill_id=skill_id,
                    fingerprint=fp,
                    run_id=row["id"],
                    finding_ref=item["id"],
                    title=item["title"],
                    severity=item["severity"],
                    cwe=item["cwe"],
                    verdict=item["verdict"],
                    body=item["body"],
                    seen_at=seen_at,
                )
            self.close_stale_generic_findings(
                skill_id=skill_id,
                project_id=row["project_id"],
                run_id=row["id"],
                seen_fingerprints=seen_fps,
                closed_at=seen_at,
            )
        self._conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (key, applied_at) VALUES (?, ?)",
            ("generic_findings_backfill_v1", _now()),
        )
        self._conn.commit()

    def _add_column(self, ddl: str) -> None:
        # Skills run in parallel threads, each opening its own connection, so
        # two connections can both see a column missing on an old database
        # and race to add it; the loser's "duplicate column" is success.
        try:
            self._conn.execute(ddl)
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise

    def _migrate_runs_status_check(self) -> None:
        """Widens runs.status's CHECK to allow 'not_configured' (the api agent
        with no key) on a database created before that status existed; saving
        such a run otherwise fails with an IntegrityError.

        Same 12-step rebuild as _migrate_attachment_kind_check, but `runs` is
        referenced by other tables and has columns appended by
        _RUNS_MIGRATIONS, so the new table is built from the existing table's
        own DDL (column order preserved) with only the CHECK list widened, and
        foreign keys are switched off for the swap as SQLite's ALTER TABLE
        documentation requires. Indexes are recreated by schema_indexes.sql
        right after _migrate().
        """
        def needs_rebuild() -> str | None:
            row = self._conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'runs'").fetchone()
            sql = row["sql"] if row else ""
            return sql if "'binary_not_found'" in sql and "'not_configured'" not in sql else None

        if needs_rebuild() is None:
            return
        self._conn.commit()
        self._conn.execute("PRAGMA foreign_keys = OFF")  # a no-op inside a transaction, so set it first
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            old_sql = needs_rebuild()  # re-read under the write lock: another connection may have migrated
            if old_sql is None:
                self._conn.rollback()
                return
            new_sql = old_sql.replace("'binary_not_found'", "'binary_not_found','not_configured'", 1)
            new_sql = re.sub(r'^\s*CREATE TABLE\s+(IF NOT EXISTS\s+)?["`\[]?runs["`\]]?', "CREATE TABLE runs_new",
                             new_sql, count=1, flags=re.IGNORECASE)
            columns = ", ".join(f'"{row["name"]}"' for row in self._conn.execute("PRAGMA table_info(runs)"))
            self._conn.execute(new_sql)
            self._conn.execute(f"INSERT INTO runs_new ({columns}) SELECT {columns} FROM runs")  # nosec B608 -- column names from PRAGMA table_info(runs), not user input
            self._conn.execute("DROP TABLE runs")
            # Every row keeps its id, so references from other tables stay valid.
            self._conn.execute("ALTER TABLE runs_new RENAME TO runs")
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        finally:
            self._conn.execute("PRAGMA foreign_keys = ON")

    def _migrate_attachment_kind_check(self) -> None:
        """Widens assessment_attachments.attachment_kind's CHECK constraint
        to allow 'vendor_doc' on a pre-existing database. Unlike a plain
        column addition (_RUNS_MIGRATIONS' ALTER TABLE ADD COLUMN idiom),
        SQLite has no ALTER TABLE for changing a CHECK constraint -- the
        only way is the documented "12-step" table-rebuild: create the new
        table under a temp name, copy every row across, drop the old one,
        rename the new one into place. A no-op (checked via
        sqlite_master.sql, not a trial insert) on any DB that already has
        the widened constraint, including every fresh install.
        """
        row = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'assessment_attachments'"
        ).fetchone()
        if row is None or "vendor_doc" in row["sql"]:
            return
        self._conn.executescript(
            """
            CREATE TABLE assessment_attachments_new (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id    INTEGER NOT NULL REFERENCES assessments(id),
                file_path        TEXT NOT NULL,
                original_name    TEXT NOT NULL,
                attachment_kind  TEXT NOT NULL CHECK (attachment_kind IN ('ai_bom','report','other','vendor_doc')),
                uploaded_at      TEXT NOT NULL
            );
            INSERT INTO assessment_attachments_new
                SELECT id, assessment_id, file_path, original_name, attachment_kind, uploaded_at
                FROM assessment_attachments;
            DROP TABLE assessment_attachments;
            ALTER TABLE assessment_attachments_new RENAME TO assessment_attachments;
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------- projects ----------

    def upsert_project(self, identifier: str, display_name: str, kind: str) -> int:
        now = _now()
        cur = self._conn.execute("SELECT id FROM projects WHERE identifier = ?", (identifier,))
        row = cur.fetchone()
        if row is not None:
            self._conn.execute(
                "UPDATE projects SET last_run_at = ? WHERE id = ?", (now, row["id"])
            )
            self._conn.commit()
            return row["id"]

        cur = self._conn.execute(
            "INSERT INTO projects (identifier, display_name, kind, first_seen_at, last_run_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (identifier, display_name, kind, now, now),
        )
        self._conn.commit()
        return cur.lastrowid

    def rename_project(self, project_id: int, display_name: str) -> None:
        """Overrides a project's auto-derived display name with a
        user-supplied one (e.g. the "Project Name" field on the New
        Assessment form). Deliberately a separate call from
        `upsert_project` -- that method never touches display_name on an
        existing row precisely so a name set here isn't silently reverted
        by a later plain `secfoo run` against the same target, which always
        re-derives the auto name from the path/URL.
        """
        self._conn.execute("UPDATE projects SET display_name = ? WHERE id = ?", (display_name, project_id))
        self._conn.commit()

    def list_projects(self) -> list[ProjectRecord]:
        rows = self._conn.execute("SELECT * FROM projects ORDER BY last_run_at DESC").fetchall()
        return [ProjectRecord(**dict(row)) for row in rows]

    def get_project(self, project_id: int) -> ProjectRecord | None:
        row = self._conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return ProjectRecord(**dict(row)) if row else None

    # ---------- runs ----------

    def create_run(
        self,
        *,
        project_id: int,
        skill_id: str,
        skill_name: str,
        agent_id: str,
        confluence_urls: list[str],
        assessment_id: int | None = None,
        model: str | None = None,
        skill_version: int | None = None,
        skill_source: str | None = None,
        skill_sha256: str | None = None,
        trigger: dict[str, object] | None = None,
    ) -> str:
        run_uuid = str(uuid.uuid4())
        trigger_json = json.dumps(trigger) if trigger is not None else None
        self._conn.execute(
            "INSERT INTO runs (run_uuid, project_id, assessment_id, skill_id, skill_name, agent_id, "
            "confluence_urls, status, started_at, model, skill_version, skill_source, skill_sha256, trigger_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?)",
            (run_uuid, project_id, assessment_id, skill_id, skill_name, agent_id, json.dumps(confluence_urls), _now(),
             model, skill_version, skill_source, skill_sha256, trigger_json),
        )
        self._conn.commit()
        return run_uuid

    def create_completed_run(
        self,
        *,
        run_uuid: str,
        project_id: int,
        skill_id: str,
        skill_name: str,
        agent_id: str,
        confluence_urls: list[str],
        status: str,
        exit_code: int | None,
        started_at: str,
        finished_at: str | None,
        duration_seconds: float | None,
        report_path: str | None,
        critical_count: int = 0,
        high_count: int = 0,
        medium_count: int = 0,
        low_count: int = 0,
        info_count: int = 0,
        assessment_id: int | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cost_usd: float | None = None,
        scan_scope: list[str] | None = None,
        overall_rating: str | None = None,
    ) -> None:
        """Insert a run that already completed in another process."""
        self._conn.execute(
            "INSERT INTO runs (run_uuid, project_id, skill_id, skill_name, agent_id, confluence_urls, "
            "status, exit_code, started_at, finished_at, duration_seconds, report_path, "
            "critical_count, high_count, medium_count, low_count, info_count, assessment_id, "
            "input_tokens, output_tokens, cost_usd, scan_scope, overall_rating) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_uuid, project_id, skill_id, skill_name, agent_id, json.dumps(confluence_urls),
                status, exit_code, started_at, finished_at, duration_seconds, report_path,
                critical_count, high_count, medium_count, low_count, info_count, assessment_id,
                input_tokens, output_tokens, cost_usd,
                None if scan_scope is None else json.dumps(scan_scope),
                (overall_rating or "").strip().lower() or None,
            ),
        )
        self._conn.commit()

    def complete_run(
        self,
        run_uuid: str,
        *,
        status: str,
        exit_code: int | None,
        duration_seconds: float | None,
        report_path: str | None,
        prompt_path: str | None,
        stderr_excerpt: str | None,
        critical_count: int = 0,
        high_count: int = 0,
        medium_count: int = 0,
        low_count: int = 0,
        info_count: int = 0,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cost_usd: float | None = None,
        target_commit: str | None = None,  # Memory Bank: HEAD SHA of the scanned repo.
        memory_enabled: bool | None = None,
        scan_scope: list[str] | None = None,  # Memory Bank: None = full scan.
        overall_rating: str | None = None,  # #131: the report's own rating, normalized to lowercase.
        rai_dimensions: list[dict] | None = None,  # #131: parsed Dimension Coverage rows.
        rai_findings: list[dict] | None = None,  # #131: parsed Findings Register rows.
    ) -> None:
        rating = (overall_rating or "").strip().lower() or None
        # Structured RAI rows mean the report was parsed at completion, so an
        # absent rating is authoritative "checked, no rating". Store the ''
        # sentinel rather than NULL: a later repository open must not re-read
        # that report in the migration.
        if rating is None and (rai_dimensions is not None or rai_findings is not None):
            rating = ""
        with self._conn:
            self._conn.execute(
                "UPDATE runs SET status = ?, exit_code = ?, finished_at = ?, duration_seconds = ?, "
                "report_path = ?, prompt_path = ?, stderr_excerpt = ?, critical_count = ?, high_count = ?, "
                "medium_count = ?, low_count = ?, info_count = ?, input_tokens = ?, output_tokens = ?, "
                "cost_usd = ?, target_commit = ?, memory_enabled = ?, scan_scope = ?, overall_rating = ? "
                "WHERE run_uuid = ?",
                (
                    status,
                    exit_code,
                    _now(),
                    duration_seconds,
                    report_path,
                    prompt_path,
                    stderr_excerpt,
                    critical_count,
                    high_count,
                    medium_count,
                    low_count,
                    info_count,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                    target_commit,
                    None if memory_enabled is None else int(memory_enabled),
                    None if scan_scope is None else json.dumps(scan_scope),
                    rating,
                    run_uuid,
                ),
            )
            if rai_dimensions is not None or rai_findings is not None:
                run = self._conn.execute(
                    "SELECT id, project_id, assessment_id FROM runs WHERE run_uuid = ?", (run_uuid,)
                ).fetchone()
                if run is not None:
                    # #131 review: RAI rows are supplementary evidence. A
                    # repeated finding ID or a malformed row must never roll
                    # back the run UPDATE above: that would turn a scan that
                    # succeeded (and was paid for) into a crashed run. Keep
                    # the rows in a savepoint and drop them on any error.
                    self._conn.execute("SAVEPOINT responsible_ai_rows")
                    try:
                        if rai_dimensions is not None:
                            self._conn.execute("DELETE FROM rai_dimensions WHERE run_id = ?", (run["id"],))
                            self._conn.executemany(
                                "INSERT OR IGNORE INTO rai_dimensions (run_id, project_id, assessment_id, "
                                "dimension, status, evidence, finding_ids, stakes_tier, profile_json) "
                                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                [
                                    (
                                        run["id"],
                                        run["project_id"],
                                        run["assessment_id"],
                                        row["dimension"],
                                        row["status"],
                                        row.get("evidence", ""),
                                        json.dumps(row.get("finding_ids", [])),
                                        row.get("stakes_tier", ""),
                                        json.dumps(row.get("profile", {})),
                                    )
                                    for row in rai_dimensions
                                ],
                            )
                        if rai_findings is not None:
                            self._conn.execute("DELETE FROM rai_findings WHERE run_id = ?", (run["id"],))
                            self._conn.executemany(
                                "INSERT OR IGNORE INTO rai_findings (run_id, project_id, assessment_id, "
                                "finding_ref, title, severity, dimension, framework, stakes, description, "
                                "recommendation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                [
                                    (
                                        run["id"],
                                        run["project_id"],
                                        run["assessment_id"],
                                        row["finding_ref"],
                                        row["title"],
                                        row["severity"],
                                        row.get("dimension", ""),
                                        row.get("framework", ""),
                                        row.get("stakes", ""),
                                        row.get("description", ""),
                                        row.get("recommendation", ""),
                                    )
                                    for row in rai_findings
                                ],
                            )
                    except Exception:
                        self._conn.execute("ROLLBACK TO SAVEPOINT responsible_ai_rows")
                        logger.exception("Failed to persist Responsible AI evidence for run %s", run_uuid)
                    finally:
                        self._conn.execute("RELEASE SAVEPOINT responsible_ai_rows")
        self._conn.commit()

    def resolve_project_ref(self, ref: str) -> int | None:
        """A project id from what a user would type for `--project`: its
        numeric id, its identifier (path / repository URL), or its display
        name. None when nothing matches, or when a display name is shared
        by several projects (the caller should ask for the id instead)."""
        ref = ref.strip()
        if ref.isdigit():
            row = self._conn.execute("SELECT id FROM projects WHERE id = ?", (int(ref),)).fetchone()
            if row:
                return row["id"]
        found = self.find_project_id(ref)
        if found is not None:
            return found
        rows = self._conn.execute("SELECT id FROM projects WHERE display_name = ?", (ref,)).fetchall()
        return rows[0]["id"] if len(rows) == 1 else None

    @property
    def connection(self) -> sqlite3.Connection:
        """The underlying connection, for modules that own a table group's
        writes end to end (runtime/evidence.py) and need one transaction."""
        return self._conn

    def find_project_id(self, identifier: str) -> int | None:
        """The id of an existing project, without creating one (unlike
        upsert_project). Used to check for a repeat scan before running."""
        row = self._conn.execute("SELECT id FROM projects WHERE identifier = ?", (identifier,)).fetchone()
        return row["id"] if row else None

    def get_last_commit(self, *, project_id: int, skill_id: str) -> str | None:
        """Return the HEAD SHA from the most recent successful run for this
        project+skill, or None if no prior run exists.
        Used by Memory Bank to compute incremental diffs on rescans.

        Only the most recent successful run counts: if it has no commit (it
        scanned uncommitted edits, or isn't a git target), this returns None
        so the next scan is a full one. Falling back to an older run's commit
        would miss edits that run saw and that were undone since (SECFOO-80).
        """
        row = self._conn.execute(
            "SELECT target_commit FROM runs WHERE project_id = ? AND skill_id = ? "
            "AND status = 'success' "
            "ORDER BY rowid DESC LIMIT 1",
            (project_id, skill_id),
        ).fetchone()
        return row["target_commit"] if row else None

    def open_finding_severity_counts(self, skill_id: str, *, project_id: int) -> dict[str, int]:
        """Open findings in a skill's findings register, by severity tier
        (critical/high/medium/low/info). An incremental scan's report only
        covers the files it was sent, so its run counts come from here
        instead: what's still open across the whole project (SECFOO-80)."""
        table = _FINDINGS_TABLES[skill_id]
        rows = self._conn.execute(
            f"SELECT LOWER(TRIM(severity)) AS tier, COUNT(*) AS n FROM {table} "  # nosec B608 -- table from a fixed dict
            "WHERE project_id = ? AND status = 'open' GROUP BY tier",
            (project_id,),
        ).fetchall()
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for row in rows:
            tier = "info" if row["tier"] in ("info", "informational") else row["tier"]
            if tier in counts:
                counts[tier] += row["n"]
        return counts

    def set_run_severity_counts(self, run_uuid: str, counts: dict[str, int]) -> None:
        """Overwrite a finished run's severity counts (see open_finding_severity_counts)."""
        self._conn.execute(
            "UPDATE runs SET critical_count = ?, high_count = ?, medium_count = ?, low_count = ?, info_count = ? "
            "WHERE run_uuid = ?",
            (counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"], run_uuid),
        )
        self._conn.commit()

    def mark_run_synced(self, run_uuid: str) -> None:
        """Records that this run has been pushed to the enterprise portal.
        Called by `secfoo cloud` after a successful `push_run()` -- see
        cloud.py. Idempotent: syncing an already-synced run just updates
        the timestamp.
        """
        self._conn.execute(
            "UPDATE runs SET cloud_synced_at = ?, last_sync_error = NULL, next_sync_at = NULL WHERE run_uuid = ?",
            (_now(), run_uuid),
        )
        self._conn.commit()

    def record_sync_failure(self, run_uuid: str, error: str, *, backoff_seconds: float | None = None) -> None:
        """Record a failed push attempt and schedule exponential backoff (#241)."""
        row = self._conn.execute(
            "SELECT sync_attempts FROM runs WHERE run_uuid = ?", (run_uuid,)
        ).fetchone()
        attempts = (int(row["sync_attempts"]) if row is not None else 0) + 1
        delay = backoff_seconds if backoff_seconds is not None else min(3600.0, 30.0 * (2 ** min(attempts - 1, 7)))
        from datetime import datetime, timedelta, timezone

        next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
        self._conn.execute(
            "UPDATE runs SET sync_attempts = ?, last_sync_error = ?, next_sync_at = ? WHERE run_uuid = ?",
            (attempts, error[:500], next_at, run_uuid),
        )
        self._conn.commit()

    def list_unsynced_runs(
        self,
        limit: int = 500,
        *,
        include_outcomes: bool = False,
        respect_backoff: bool = False,
        attempted_only: bool = False,
    ) -> list[RunRecord]:
        """Runs never pushed to the portal (`secfoo cloud sync` / outbox flush)."""
        if include_outcomes:
            status_clause = "runs.status IN ('success','failed','timeout','binary_not_found','not_configured','skipped','not_submitted')"
        else:
            status_clause = "runs.status = 'success'"
        params: list[object] = []
        backoff_clause = ""
        if respect_backoff:
            backoff_clause = " AND (runs.next_sync_at IS NULL OR runs.next_sync_at <= ?)"
            params.append(_now())
        if attempted_only:
            # The automatic outbox only retries runs whose push already failed;
            # never-attempted runs (e.g. from before `cloud login`) need an
            # explicit `secfoo cloud sync`.
            backoff_clause += " AND runs.sync_attempts > 0"
        params.append(limit)
        rows = self._conn.execute(
            "SELECT runs.*, projects.display_name FROM runs "
            "JOIN projects ON projects.id = runs.project_id "
            f"WHERE {status_clause} AND runs.cloud_synced_at IS NULL{backoff_clause} "  # nosec B608 -- fixed status clause
            "ORDER BY runs.started_at ASC LIMIT ?",
            params,
        ).fetchall()
        return [self._row_to_run(row) for row in rows]

    def queued_sync_summary(self, *, include_outcomes: bool = True) -> dict[str, int]:
        """Count queued runs grouped by last_sync_error (#241)."""
        runs = self.list_unsynced_runs(limit=1000, include_outcomes=include_outcomes)
        grouped: dict[str, int] = {}
        for r in runs:
            key = r.last_sync_error or "never attempted"
            grouped[key] = grouped.get(key, 0) + 1
        return grouped

    def _row_to_run(self, row: sqlite3.Row) -> RunRecord:
        data = dict(row)
        confluence_urls = json.loads(data.pop("confluence_urls") or "[]")
        project_display_name = data.pop("display_name", None)
        raw_trigger = data.pop("trigger_json", None)
        trigger = json.loads(raw_trigger) if raw_trigger else None
        if data.get("scan_scope") is not None:
            data["scan_scope"] = json.loads(data["scan_scope"])
        return RunRecord(
            confluence_urls=confluence_urls,
            project_display_name=project_display_name,
            trigger=trigger,
            **data,
        )

    def total_cost_usd(self, *, project_id: int | None = None) -> float:
        query = "SELECT COALESCE(SUM(cost_usd), 0) AS total FROM runs WHERE 1=1"
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        row = self._conn.execute(query, params).fetchone()
        return float(row["total"])

    def list_runs(
        self,
        *,
        project_id: int | None = None,
        assessment_id: int | None = None,
        skill_id: str | None = None,
        limit: int = 200,
        offset: int = 0,
        status: str | None = None,
    ) -> list[RunRecord]:
        query = (
            "SELECT runs.*, projects.display_name FROM runs "
            "JOIN projects ON projects.id = runs.project_id WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND runs.project_id = ?"
            params.append(project_id)
        if assessment_id is not None:
            query += " AND runs.assessment_id = ?"
            params.append(assessment_id)
        if skill_id is not None:
            query += " AND runs.skill_id = ?"
            params.append(skill_id)
        if status is not None:
            query += " AND runs.status = ?"
            params.append(status)
        query += " ORDER BY runs.started_at DESC, runs.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_run(row) for row in rows]

    def count_runs(
        self,
        *,
        project_id: int | None = None,
        assessment_id: int | None = None,
        skill_id: str | None = None,
        status: str | None = None,
    ) -> int:
        query = "SELECT COUNT(*) c FROM runs WHERE 1=1"
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        if assessment_id is not None:
            query += " AND assessment_id = ?"
            params.append(assessment_id)
        if skill_id is not None:
            query += " AND skill_id = ?"
            params.append(skill_id)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        return self._conn.execute(query, params).fetchone()["c"]

    def agent_run_stats(self) -> dict[str, dict]:
        """Per-agent run count, last run, last success and last status --
        backs the dashboard's agent health cards."""
        rows = self._conn.execute(
            "SELECT agent_id, COUNT(*) runs, MAX(started_at) last_run_at, "
            "MAX(CASE WHEN status = 'success' THEN started_at END) last_success_at "
            "FROM runs GROUP BY agent_id"
        ).fetchall()
        stats = {row["agent_id"]: dict(row) for row in rows}
        for row in self._conn.execute(
            "SELECT agent_id, status FROM runs r WHERE started_at = "
            "(SELECT MAX(started_at) FROM runs WHERE agent_id = r.agent_id)"
        ).fetchall():
            stats[row["agent_id"]]["last_status"] = row["status"]
        return stats

    def get_run(self, run_uuid: str) -> RunRecord | None:
        row = self._conn.execute(
            "SELECT runs.*, projects.display_name FROM runs "
            "JOIN projects ON projects.id = runs.project_id WHERE runs.run_uuid = ?",
            (run_uuid,),
        ).fetchone()
        return self._row_to_run(row) if row else None

    def replace_context_sources(self, run_uuid: str, rows: list[tuple[str, str, bool, str]]) -> None:
        """Replace all context sources recorded for a run in one transaction (#125)."""
        run_row = self._conn.execute("SELECT id FROM runs WHERE run_uuid = ?", (run_uuid,)).fetchone()
        if not run_row:
            return
        run_id = run_row["id"]
        with self._conn:
            self._conn.execute("DELETE FROM context_sources WHERE run_id = ?", (run_id,))
            for position, (source, type_, reached, notes) in enumerate(rows):
                self._conn.execute(
                    "INSERT INTO context_sources (run_id, position, source, type, reached, notes) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (run_id, position, source, type_, 1 if reached else 0, notes),
                )

    def list_context_sources(self, run_uuid: str) -> list[ContextSourceRecord]:
        """List context sources recorded for a run ordered by position (#125)."""
        run_row = self._conn.execute("SELECT id FROM runs WHERE run_uuid = ?", (run_uuid,)).fetchone()
        if not run_row:
            return []
        rows = self._conn.execute(
            "SELECT id, run_id, position, source, type, reached, notes FROM context_sources "
            "WHERE run_id = ? ORDER BY position ASC",
            (run_row["id"],),
        ).fetchall()
        return [
            ContextSourceRecord(
                id=row["id"],
                run_id=row["run_id"],
                position=row["position"],
                source=row["source"],
                type=row["type"],
                reached=bool(row["reached"]),
                notes=row["notes"],
            )
            for row in rows
        ]

    def previous_skill_sha256(self, *, skill_id: str, before_started_at: str, exclude_run_uuid: str) -> str | None:
        """The skill_sha256 of the most recent earlier run of `skill_id`
        (#93's "definition changed" marker on the run detail page) --
        across every project and source, since the same skill id is one
        activity regardless of where its definition came from."""
        row = self._conn.execute(
            "SELECT skill_sha256 FROM runs WHERE skill_id = ? AND run_uuid != ? AND started_at < ? "
            "AND skill_sha256 IS NOT NULL ORDER BY started_at DESC LIMIT 1",
            (skill_id, exclude_run_uuid, before_started_at),
        ).fetchone()
        return row["skill_sha256"] if row else None

    def severity_totals(self, *, project_id: int | None = None) -> SeverityCounts:
        query = (
            "SELECT COALESCE(SUM(critical_count),0) c, COALESCE(SUM(high_count),0) h, "
            "COALESCE(SUM(medium_count),0) m, COALESCE(SUM(low_count),0) l, "
            "COALESCE(SUM(info_count),0) i FROM runs WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        row = self._conn.execute(query, params).fetchone()
        return SeverityCounts(critical=row["c"], high=row["h"], medium=row["m"], low=row["l"], info=row["i"])

    def cost_summary(self, *, group_by: str, project_id: int | None = None, since: str | None = None) -> list[CostRow]:
        """AI spend grouped by agent, skill, project, or model. Runs whose agent
        doesn't report cost are counted in `unpriced_runs`, not as $0."""
        group_sql = {
            "agent": "runs.agent_id",
            "skill": "runs.skill_name",
            "project": "projects.display_name",
            "model": "COALESCE(NULLIF(runs.model, ''), '(default)')",
        }[group_by]
        query = (
            f"SELECT {group_sql} AS label, COUNT(*) AS runs, "  # nosec B608 -- group_sql comes from the fixed dict above
            # No COALESCE here: SQLite's SUM() already returns NULL (not 0)
            # when every value in the group is NULL, and that distinction is
            # exactly "unknown" vs "zero" -- collapsing it to 0 is SECFOO-34.
            "SUM(runs.input_tokens) AS input_tokens, "
            "SUM(runs.output_tokens) AS output_tokens, "
            "SUM(runs.cost_usd) AS cost_usd, "
            "SUM(CASE WHEN runs.cost_usd IS NULL THEN 1 ELSE 0 END) AS unpriced_runs "
            "FROM runs JOIN projects ON projects.id = runs.project_id "
            "WHERE runs.status NOT IN ('pending','running')"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND runs.project_id = ?"
            params.append(project_id)
        if since is not None:
            query += " AND runs.started_at >= ?"
            params.append(since)
        query += f" GROUP BY {group_sql} ORDER BY cost_usd DESC, runs DESC"
        return [CostRow(**dict(row)) for row in self._conn.execute(query, params).fetchall()]

    def assessment_severity_totals(self, assessment_id: int) -> SeverityCounts:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(critical_count),0) c, COALESCE(SUM(high_count),0) h, "
            "COALESCE(SUM(medium_count),0) m, COALESCE(SUM(low_count),0) l, "
            "COALESCE(SUM(info_count),0) i FROM runs WHERE assessment_id = ?",
            (assessment_id,),
        ).fetchone()
        return SeverityCounts(critical=row["c"], high=row["h"], medium=row["m"], low=row["l"], info=row["i"])

    def activity_summary_by_project(self, skill_id: str) -> list[dict]:
        """Per-project rollup of one activity (skill), newest first.

        Backs the per-activity dashboard pages: for each project ever
        scanned with this skill, its latest run, that run's status, and the
        severity totals across *all* of this skill's runs for the project.
        """
        rows = self._conn.execute(
            """
            SELECT
                projects.id            AS project_id,
                projects.display_name  AS project_display_name,
                projects.kind          AS project_kind,
                COUNT(runs.id)         AS run_count,
                MAX(runs.started_at)   AS latest_started_at,
                COALESCE(SUM(runs.critical_count), 0) AS critical_count,
                COALESCE(SUM(runs.high_count), 0)     AS high_count,
                COALESCE(SUM(runs.medium_count), 0)   AS medium_count,
                COALESCE(SUM(runs.low_count), 0)      AS low_count,
                COALESCE(SUM(runs.info_count), 0)     AS info_count
            FROM runs
            JOIN projects ON projects.id = runs.project_id
            WHERE runs.skill_id = ?
            GROUP BY projects.id
            ORDER BY latest_started_at DESC, projects.id DESC
            """,
            (skill_id,),
        ).fetchall()

        summary = []
        for row in rows:
            data = dict(row)
            # The run row backing `latest_started_at`, for status + deep link.
            latest = self._conn.execute(
                "SELECT run_uuid, status, assessment_id FROM runs "
                "WHERE skill_id = ? AND project_id = ? ORDER BY started_at DESC LIMIT 1",
                (skill_id, data["project_id"]),
            ).fetchone()
            data["latest_run_uuid"] = latest["run_uuid"] if latest else None
            data["latest_status"] = latest["status"] if latest else None
            data["latest_assessment_id"] = latest["assessment_id"] if latest else None

            # Separate from `latest` above: the most recent *successful*
            # run's report, specifically for dashboard content extraction
            # (diagram, design verdict) -- a failed/timeout run has no
            # report to read, but shouldn't hide an earlier successful one.
            latest_success = self._conn.execute(
                "SELECT run_uuid, report_path, finished_at FROM runs WHERE skill_id = ? AND project_id = ? "
                "AND status = 'success' AND report_path IS NOT NULL "
                "ORDER BY started_at DESC LIMIT 1",
                (skill_id, data["project_id"]),
            ).fetchone()
            data["latest_success_report_path"] = latest_success["report_path"] if latest_success else None
            # Which run that content came from, and when -- so a verdict links
            # to the review it was read from, not a later failed run.
            data["latest_success_run_uuid"] = latest_success["run_uuid"] if latest_success else None
            data["latest_success_at"] = latest_success["finished_at"] if latest_success else None

            summary.append(data)
        return summary

    def project_activity_coverage(self, project_id: int) -> dict[str, dict]:
        """Per-activity rollup for ONE project, keyed by skill_id -- the
        mirror image of activity_summary_by_project. Backs the project
        page's "which analyses has this project actually had" breakdown.
        """
        rows = self._conn.execute(
            """
            SELECT
                skill_id,
                COUNT(*)             AS run_count,
                MAX(started_at)      AS latest_started_at,
                COALESCE(SUM(critical_count), 0) AS critical_count,
                COALESCE(SUM(high_count), 0)     AS high_count,
                COALESCE(SUM(medium_count), 0)   AS medium_count,
                COALESCE(SUM(low_count), 0)      AS low_count,
                COALESCE(SUM(info_count), 0)     AS info_count
            FROM runs
            WHERE project_id = ?
            GROUP BY skill_id
            """,
            (project_id,),
        ).fetchall()
        return {row["skill_id"]: dict(row) for row in rows}

    def activity_severity_totals(self, skill_id: str) -> SeverityCounts:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(critical_count),0) c, COALESCE(SUM(high_count),0) h, "
            "COALESCE(SUM(medium_count),0) m, COALESCE(SUM(low_count),0) l, "
            "COALESCE(SUM(info_count),0) i FROM runs WHERE skill_id = ?",
            (skill_id,),
        ).fetchone()
        return SeverityCounts(critical=row["c"], high=row["h"], medium=row["m"], low=row["l"], info=row["i"])

    def skill_coverage(self) -> dict[str, int]:
        """Number of distinct PROJECTS with at least one successful run of
        each skill -- backs the dashboard's activity-coverage panel.

        Deliberately project-scoped, not assessment-scoped. Assessments are
        an optional case-file wrapper: a plain `secfoo run` (and every run
        predating the assessment feature) has assessment_id NULL, so
        counting distinct assessments reported 0% coverage for activities
        that had genuinely been run many times. "Which of our applications
        have had this analysis?" is the question this panel answers.
        """
        rows = self._conn.execute(
            "SELECT skill_id, COUNT(DISTINCT project_id) c FROM runs "
            "WHERE status = 'success' GROUP BY skill_id"
        ).fetchall()
        return {row["skill_id"]: row["c"] for row in rows}

    # ---------- assessments ----------

    def _responsible_ai_badges(self, assessment_id: int, status: str) -> tuple[str | None, str | None]:
        """Badge pair derived from the most recent successful Responsible AI
        Compliance run attached to this assessment.

        #131 stores that run's rating on the run itself, so the common path
        is one indexed SQL read and never opens a report file. Legacy runs
        (or ones written without a rating, e.g. by older portal payloads)
        still fall back to the stored report once per read; their rating is
        backfilled into the column at repository open when possible.
        """
        row = self._conn.execute(
            "SELECT overall_rating, report_path FROM runs WHERE assessment_id = ? "
            "AND skill_id = 'responsible-ai-compliance' AND status = 'success' "
            "ORDER BY started_at DESC, id DESC LIMIT 1",
            (assessment_id,),
        ).fetchone()
        if row is None:
            return None, None
        rating = (row["overall_rating"] or "").strip().lower()
        # NULL means "not parsed yet" (a legacy run); '' is the "parsed,
        # no rating" sentinel written at completion or by the migration.
        # Only NULL falls back to the report file, so a page load never
        # re-opens a report for a run we already checked.
        if row["overall_rating"] is None and row["report_path"]:
            try:
                text = read_stored_report(Path(row["report_path"]))
                rating = extract_overall_risk_rating(text) if text else ""
            except Exception:  # noqa: BLE001 -- malformed stored report -> not rated
                rating = ""
        risk = RESPONSIBLE_AI_RISK_BY_RATING.get(rating)
        if risk is None:
            return None, None
        ra_status = "confirmed" if status == "completed" else "provisional"
        return risk, ra_status

    def _row_to_assessment(self, row: sqlite3.Row) -> AssessmentRecord:
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        severity = self.assessment_severity_totals(data["id"])
        responsible_ai_risk, responsible_ai_status = self._responsible_ai_badges(data["id"], data["status"])
        return AssessmentRecord(
            project_display_name=project_display_name,
            critical_count=severity.critical,
            high_count=severity.high,
            medium_count=severity.medium,
            low_count=severity.low,
            info_count=severity.info,
            responsible_ai_risk=responsible_ai_risk,
            responsible_ai_status=responsible_ai_status,
            **data,
        )

    def create_assessment(
        self,
        *,
        project_id: int,
        assessment_type: str,
        status: str = "ready",
        application_id: str | None = None,
        sar_number: str | None = None,
        reviewer: str | None = None,
        review_date: str | None = None,
        notes: str | None = None,
        assessment_uuid: str | None = None,
    ) -> int:
        now = _now()
        # A stable cross-machine identity, distinct from the local
        # autoincrement id -- see schema.sql's comment on this column.
        # `assessment_uuid` is only ever passed explicitly by the portal's
        # ingest handler, which needs to create the row with a uuid it
        # already received from the CLI rather than minting a new one.
        assessment_uuid = assessment_uuid or str(uuid.uuid4())
        cur = self._conn.execute(
            "INSERT INTO assessments (project_id, assessment_type, status, application_id, sar_number, "
            "reviewer, review_date, notes, created_at, updated_at, assessment_uuid) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                project_id, assessment_type, status, application_id, sar_number, reviewer, review_date, notes,
                now, now, assessment_uuid,
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_assessment_by_uuid(self, assessment_uuid: str) -> AssessmentRecord | None:
        row = self._conn.execute(
            "SELECT assessments.*, projects.display_name FROM assessments "
            "JOIN projects ON projects.id = assessments.project_id WHERE assessments.assessment_uuid = ?",
            (assessment_uuid,),
        ).fetchone()
        return self._row_to_assessment(row) if row else None

    def update_assessment(self, assessment_id: int, **fields: object) -> None:
        if not fields:
            return
        unknown = set(fields) - _ASSESSMENT_UPDATE_FIELDS
        if unknown:
            raise ValueError(f"Unknown assessment field(s): {sorted(unknown)}")
        set_clause = ", ".join(f"{k} = ?" for k in fields) + ", updated_at = ?"
        params = [*fields.values(), _now(), assessment_id]
        self._conn.execute(f"UPDATE assessments SET {set_clause} WHERE id = ?", params)  # nosec B608 -- column names from _ASSESSMENT_UPDATE_FIELDS whitelist above
        self._conn.commit()

    def get_assessment(self, assessment_id: int) -> AssessmentRecord | None:
        row = self._conn.execute(
            "SELECT assessments.*, projects.display_name FROM assessments "
            "JOIN projects ON projects.id = assessments.project_id WHERE assessments.id = ?",
            (assessment_id,),
        ).fetchone()
        return self._row_to_assessment(row) if row else None

    def find_assessment_by_application_id(self, *, project_id: int, application_id: str) -> AssessmentRecord | None:
        """The most-recently-updated assessment for this project carrying
        this application ID -- used by execute_runs()'s auto-creation
        (and the portal's ingest handler) to consolidate repeat runs
        against the same real-world system under one case file instead
        of minting a new assessment every single `secfoo run`. Scoped to
        project_id, not just application_id alone, so a typo'd/reused ID
        against an unrelated target can't silently attach to the wrong
        system's case file.
        """
        row = self._conn.execute(
            "SELECT assessments.*, projects.display_name FROM assessments "
            "JOIN projects ON projects.id = assessments.project_id "
            "WHERE assessments.project_id = ? AND assessments.application_id = ? "
            "ORDER BY assessments.updated_at DESC LIMIT 1",
            (project_id, application_id),
        ).fetchone()
        return self._row_to_assessment(row) if row else None

    def list_assessments(
        self,
        *,
        assessment_type: str | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[AssessmentRecord]:
        query = (
            "SELECT assessments.*, projects.display_name FROM assessments "
            "JOIN projects ON projects.id = assessments.project_id WHERE 1=1"
        )
        params: list[object] = []
        if assessment_type is not None:
            query += " AND assessments.assessment_type = ?"
            params.append(assessment_type)
        if status is not None:
            query += " AND assessments.status = ?"
            params.append(status)
        if search:
            query += (
                " AND (projects.display_name LIKE ? OR assessments.application_id LIKE ? "
                "OR assessments.sar_number LIKE ?)"
            )
            like = f"%{search}%"
            params.extend([like, like, like])
        query += " ORDER BY assessments.updated_at DESC, assessments.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_assessment(row) for row in rows]

    def count_assessments(
        self,
        *,
        assessment_type: str | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> int:
        if search:
            query = (
                "SELECT COUNT(*) c FROM assessments "
                "JOIN projects ON projects.id = assessments.project_id WHERE 1=1"
            )
        else:
            query = "SELECT COUNT(*) c FROM assessments WHERE 1=1"
        params: list[object] = []
        if assessment_type is not None:
            query += " AND assessments.assessment_type = ?"
            params.append(assessment_type)
        if status is not None:
            query += " AND assessments.status = ?"
            params.append(status)
        if search:
            query += (
                " AND (projects.display_name LIKE ? OR assessments.application_id LIKE ? "
                "OR assessments.sar_number LIKE ?)"
            )
            like = f"%{search}%"
            params.extend([like, like, like])
        return self._conn.execute(query, params).fetchone()["c"]

    def count_assessments_with_responsible_ai_risk(self) -> int:
        """Count rated assessments from the stored ratings, not by opening
        every assessment's report on each overview page load (#131). Only
        legacy runs still need a report read to resolve their rating.
        """
        placeholders = ",".join("?" for _ in RESPONSIBLE_AI_RISK_BY_RATING)
        row = self._conn.execute(
            "SELECT COUNT(DISTINCT assessment_id) c FROM runs WHERE assessment_id IS NOT NULL "  # nosec B608 -- only ? placeholders are interpolated
            "AND skill_id = 'responsible-ai-compliance' AND status = 'success' "
            f"AND LOWER(overall_rating) IN ({placeholders})",
            tuple(RESPONSIBLE_AI_RISK_BY_RATING),
        ).fetchone()
        count = row["c"]
        legacy = self._conn.execute(
            "SELECT DISTINCT assessment_id FROM runs WHERE assessment_id IS NOT NULL "
            "AND skill_id = 'responsible-ai-compliance' AND status = 'success' "
            "AND overall_rating IS NULL"
        ).fetchall()
        for item in legacy:
            assessment = self._conn.execute(
                "SELECT status FROM assessments WHERE id = ?", (item["assessment_id"],)
            ).fetchone()
            if assessment and self._responsible_ai_badges(item["assessment_id"], assessment["status"])[0]:
                count += 1
        return count

    def responsible_ai_rated_assessments(self) -> list[dict]:
        """Every assessment that carries a Responsible AI risk rating, lightest form first.

        The `/responsible-ai` page needs the risk tier and rating status of
        every rated assessment to build its stat cards, but only one page of
        rows to render. Hydrating full `AssessmentRecord`s for all of them
        (three queries each) and then discarding all but ten was the old
        cost; this single query returns the columns the page needs, in the
        same `updated_at DESC, id DESC` order as `list_assessments` (#400).
        """
        rows = self._conn.execute(
            "SELECT a.id, a.status, p.display_name, r.overall_rating, r.report_path "
            "FROM assessments a "
            "JOIN projects p ON p.id = a.project_id "
            "JOIN runs r ON r.id = ("
            "  SELECT r2.id FROM runs r2 WHERE r2.assessment_id = a.id "
            "  AND r2.skill_id = 'responsible-ai-compliance' AND r2.status = 'success' "
            "  ORDER BY r2.started_at DESC, r2.id DESC LIMIT 1"
            ") ORDER BY a.updated_at DESC, a.id DESC"
        ).fetchall()
        rated: list[dict] = []
        for row in rows:
            rating = (row["overall_rating"] or "").strip().lower()
            # NULL means "not parsed yet" (a legacy run); read its report once,
            # the same fallback `_responsible_ai_badges` uses.
            if row["overall_rating"] is None and row["report_path"]:
                try:
                    text = read_stored_report(Path(row["report_path"]))
                    rating = extract_overall_risk_rating(text) if text else ""
                except Exception:  # noqa: BLE001 -- malformed stored report -> not rated
                    rating = ""
            risk = RESPONSIBLE_AI_RISK_BY_RATING.get(rating)
            if risk is None:
                continue
            rated.append(
                {
                    "id": row["id"],
                    "project_display_name": row["display_name"],
                    "responsible_ai_risk": risk,
                    "responsible_ai_status": "confirmed" if row["status"] == "completed" else "provisional",
                    "status": row["status"],
                }
            )
        return rated

    def latest_success_report_paths(self, *, assessment_type: str, skill_id: str) -> list[str]:
        """Report paths of the newest successful `skill_id` run on every assessment of `assessment_type`.

        The Third-Party page aggregates CCM conformance across every vendor,
        so it cannot page the assessments it reads. This resolves "newest
        successful run per assessment" in one query instead of loading up to
        10,000 assessments and asking for each one's runs in turn (#400).
        """
        rows = self._conn.execute(
            "SELECT r.report_path FROM assessments a "
            "JOIN runs r ON r.id = ("
            "  SELECT r2.id FROM runs r2 WHERE r2.assessment_id = a.id AND r2.skill_id = ? "
            "  AND r2.status = 'success' ORDER BY r2.started_at DESC, r2.id DESC LIMIT 1"
            ") WHERE a.assessment_type = ? AND r.report_path IS NOT NULL AND r.report_path != '' "
            "ORDER BY a.id",
            (skill_id, assessment_type),
        ).fetchall()
        return [row["report_path"] for row in rows]

    def delete_assessment(self, assessment_id: int) -> None:
        self._conn.execute("UPDATE runs SET assessment_id = NULL WHERE assessment_id = ?", (assessment_id,))
        # Per-run RAI snapshots keep their evidence after the assessment is
        # deleted, but must drop the reference to it (#131).
        self._conn.execute(
            "UPDATE rai_dimensions SET assessment_id = NULL WHERE assessment_id = ?", (assessment_id,)
        )
        self._conn.execute(
            "UPDATE rai_findings SET assessment_id = NULL WHERE assessment_id = ?", (assessment_id,)
        )
        self._conn.execute("UPDATE exceptions SET assessment_id = NULL WHERE assessment_id = ?", (assessment_id,))
        attachments = self._conn.execute(
            "SELECT id, file_path FROM assessment_attachments WHERE assessment_id = ?", (assessment_id,)
        ).fetchall()
        for attachment in attachments:
            self._conn.execute("DELETE FROM ai_bom_items WHERE attachment_id = ?", (attachment["id"],))
        self._conn.execute("DELETE FROM assessment_attachments WHERE assessment_id = ?", (assessment_id,))
        self._conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        # After the deletes: a refused delete must not lose the files. Before
        # the commit: a file that can't be removed keeps its assessment.
        for attachment in attachments:
            Path(attachment["file_path"]).unlink(missing_ok=True)
        self._conn.commit()

    # ---------- attachments / AI-BOM ----------

    def add_attachment(
        self, *, assessment_id: int, file_path: str, original_name: str, attachment_kind: str
    ) -> int:
        cur = self._conn.execute(
            "INSERT INTO assessment_attachments (assessment_id, file_path, original_name, attachment_kind, "
            "uploaded_at) VALUES (?, ?, ?, ?, ?)",
            (assessment_id, file_path, original_name, attachment_kind, _now()),
        )
        self._conn.commit()
        return cur.lastrowid

    def list_attachments(
        self, assessment_id: int, *, limit: int | None = None, offset: int = 0
    ) -> list[AttachmentRecord]:
        query = (
            "SELECT * FROM assessment_attachments WHERE assessment_id = ? "
            "ORDER BY uploaded_at DESC, id DESC"
        )
        params: list[object] = [assessment_id]
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [AttachmentRecord(**dict(row)) for row in rows]

    def count_attachments(self, assessment_id: int) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) c FROM assessment_attachments WHERE assessment_id = ?",
            (assessment_id,),
        ).fetchone()
        return row["c"]

    def add_ai_bom_items(self, attachment_id: int, items: list[dict[str, str | None]]) -> None:
        if not items:
            return
        self._conn.executemany(
            "INSERT INTO ai_bom_items (attachment_id, kind, name, provider_or_type, version, purpose) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    attachment_id,
                    item["kind"],
                    item["name"],
                    item.get("provider_or_type"),
                    item.get("version"),
                    item.get("purpose"),
                )
                for item in items
            ],
        )
        self._conn.commit()

    def ai_bom_counts(self, assessment_id: int) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT SUM(CASE WHEN ai_bom_items.kind = 'model' THEN 1 ELSE 0 END) models, "
            "SUM(CASE WHEN ai_bom_items.kind = 'tool' THEN 1 ELSE 0 END) tools FROM ai_bom_items "
            "JOIN assessment_attachments ON assessment_attachments.id = ai_bom_items.attachment_id "
            "WHERE assessment_attachments.assessment_id = ?",
            (assessment_id,),
        ).fetchone()
        return (row["models"] or 0, row["tools"] or 0)

    def ai_bom_counts_total(self) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT SUM(CASE WHEN kind = 'model' THEN 1 ELSE 0 END) models, "
            "SUM(CASE WHEN kind = 'tool' THEN 1 ELSE 0 END) tools FROM ai_bom_items"
        ).fetchone()
        return (row["models"] or 0, row["tools"] or 0)

    def list_ai_bom_items(self, assessment_id: int) -> list[dict[str, str | None]]:
        """Every parsed AI-BOM item attached to an assessment, newest upload
        first. Needed for the assessment page's code-vs-BOM cross-check (#131).
        """
        rows = self._conn.execute(
            "SELECT ai_bom_items.kind, ai_bom_items.name, ai_bom_items.provider_or_type, "
            "ai_bom_items.version, ai_bom_items.purpose, "
            "assessment_attachments.original_name AS source, assessment_attachments.uploaded_at "
            "FROM ai_bom_items JOIN assessment_attachments "
            "ON assessment_attachments.id = ai_bom_items.attachment_id "
            "WHERE assessment_attachments.assessment_id = ? "
            "ORDER BY assessment_attachments.uploaded_at DESC, ai_bom_items.id DESC",
            (assessment_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    # ---------- Responsible AI structured reports (#131) ----------

    # The newest successful run per project is the one whose view of a
    # system matters; older runs stay in the table as history but never
    # contribute to the heat map or finding list.
    _LATEST_RAI_RUN = (
        "AND r.id = (SELECT MAX(r2.id) FROM runs r2 WHERE r2.project_id = r.project_id "
        "AND r2.skill_id = r.skill_id AND r2.status = 'success' AND r2.report_path IS NOT NULL)"
    )

    def responsible_ai_dimensions(self, skill_id: str = "responsible-ai-compliance") -> list[dict]:
        rows = self._conn.execute(
            "SELECT d.dimension, d.status, d.evidence, d.finding_ids, d.stakes_tier, d.profile_json, "  # nosec B608 -- _LATEST_RAI_RUN is a constant
            "d.run_id, d.project_id, p.display_name AS project_display_name, r.assessment_id, "
            "r.run_uuid, r.overall_rating, r.report_path, r.finished_at AS latest_success_at "
            "FROM rai_dimensions d JOIN runs r ON r.id = d.run_id "
            "JOIN projects p ON p.id = d.project_id "
            "WHERE r.skill_id = ? AND r.status = 'success' " + self._LATEST_RAI_RUN +
            " ORDER BY p.display_name, d.rowid",
            (skill_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def responsible_ai_findings(self, skill_id: str = "responsible-ai-compliance") -> list[dict]:
        rows = self._conn.execute(
            "SELECT f.finding_ref, f.title, f.severity, f.dimension, f.framework, f.stakes, "  # nosec B608 -- _LATEST_RAI_RUN is a constant
            "f.description, f.recommendation, f.run_id, f.project_id, "
            "p.display_name AS project_display_name, r.assessment_id, r.run_uuid, r.report_path "
            "FROM rai_findings f JOIN runs r ON r.id = f.run_id "
            "JOIN projects p ON p.id = f.project_id "
            "WHERE r.skill_id = ? AND r.status = 'success' " + self._LATEST_RAI_RUN +
            " ORDER BY f.severity, p.display_name, f.id",
            (skill_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def latest_responsible_ai_profile(self, assessment_id: int) -> tuple[dict, str | None]:
        """(profile, overall_rating) from the newest successful RAI run on
        an assessment, or ({}, None). Drives the AI-BOM cross-check panel.
        """
        row = self._conn.execute(
            "SELECT d.profile_json, r.overall_rating FROM rai_dimensions d "
            "JOIN runs r ON r.id = d.run_id "
            "WHERE r.assessment_id = ? AND r.skill_id = 'responsible-ai-compliance' "
            "AND r.status = 'success' ORDER BY r.started_at DESC, r.id DESC, d.id LIMIT 1",
            (assessment_id,),
        ).fetchone()
        if row is None:
            return {}, None
        try:
            profile = json.loads(row["profile_json"] or "{}")
        except (TypeError, ValueError):
            profile = {}
        return profile if isinstance(profile, dict) else {}, row["overall_rating"]

    # ---------- exceptions ----------

    def _row_to_exception(self, row: sqlite3.Row) -> ExceptionRecord:
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        return ExceptionRecord(project_display_name=project_display_name, **data)

    def create_exception(
        self,
        *,
        project_id: int,
        title: str,
        justification: str,
        granted_by: str,
        expires_at: str,
        assessment_id: int | None = None,
        standard_or_control: str | None = None,
        status: str = "active",
    ) -> int:
        now = _now()
        cur = self._conn.execute(
            "INSERT INTO exceptions (project_id, assessment_id, title, standard_or_control, justification, "
            "granted_by, status, created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                project_id, assessment_id, title, standard_or_control, justification,
                granted_by, status, now, now, expires_at,
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def update_exception(self, exception_id: int, **fields: object) -> None:
        if not fields:
            return
        allowed = {
            "title", "standard_or_control", "justification", "granted_by", "status", "expires_at",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Unknown exception field(s): {sorted(unknown)}")
        set_clause = ", ".join(f"{k} = ?" for k in fields) + ", updated_at = ?"
        params = [*fields.values(), _now(), exception_id]
        self._conn.execute(f"UPDATE exceptions SET {set_clause} WHERE id = ?", params)  # nosec B608 -- column names from allowed whitelist above
        self._conn.commit()

    def get_exception(self, exception_id: int) -> ExceptionRecord | None:
        row = self._conn.execute(
            "SELECT exceptions.*, projects.display_name FROM exceptions "
            "JOIN projects ON projects.id = exceptions.project_id WHERE exceptions.id = ?",
            (exception_id,),
        ).fetchone()
        return self._row_to_exception(row) if row else None

    def list_exceptions(
        self, *, project_id: int | None = None, status: str | None = None, limit: int = 500
    ) -> list[ExceptionRecord]:
        query = (
            "SELECT exceptions.*, projects.display_name FROM exceptions "
            "JOIN projects ON projects.id = exceptions.project_id WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND exceptions.project_id = ?"
            params.append(project_id)
        if status is not None:
            query += " AND exceptions.status = ?"
            params.append(status)
        query += " ORDER BY exceptions.expires_at ASC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_exception(row) for row in rows]

    def delete_exception(self, exception_id: int) -> None:
        self._conn.execute("DELETE FROM exceptions WHERE id = ?", (exception_id,))
        self._conn.commit()

    def exceptions_past_expiry_count(self) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) c FROM exceptions WHERE status = 'active' AND expires_at < ?", (_now(),)
        ).fetchone()
        return row["c"]

    def exceptions_aging_buckets(self) -> dict[str, int]:
        """Active exceptions bucketed by days until expiry. Only exceptions
        already past expiry or expiring within 90 days are counted --
        matching the dashboard's "aging toward expiry" framing rather than
        every exception regardless of how far off it is.
        """
        now = datetime.now(timezone.utc)
        rows = self._conn.execute(
            "SELECT expires_at FROM exceptions WHERE status = 'active'"
        ).fetchall()
        buckets = {"past_expiry": 0, "due_0_30": 0, "due_31_60": 0, "due_61_90": 0}
        for row in rows:
            try:
                expires = datetime.fromisoformat(row["expires_at"])
            except ValueError:
                continue
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            days = (expires - now).total_seconds() / 86400
            if days < 0:
                buckets["past_expiry"] += 1
            elif days <= 30:
                buckets["due_0_30"] += 1
            elif days <= 60:
                buckets["due_31_60"] += 1
            elif days <= 90:
                buckets["due_61_90"] += 1
        return buckets

    # ---------- cross-project dashboard queries ----------

    def assessment_cycle_times_days(self) -> list[float]:
        """Days from an assessment's creation to its last update, for every
        assessment currently marked Completed -- an approximation of
        review cycle time (created_at -> completed) using the timestamps
        already tracked, on the assumption a completed assessment isn't
        edited again after completion.
        """
        rows = self._conn.execute(
            "SELECT created_at, updated_at FROM assessments WHERE status = 'completed'"
        ).fetchall()
        durations = []
        for row in rows:
            try:
                created = datetime.fromisoformat(row["created_at"])
                updated = datetime.fromisoformat(row["updated_at"])
            except ValueError:
                continue
            durations.append((updated - created).total_seconds() / 86400)
        return durations

    def architecture_coverage(self, skill_id: str) -> tuple[int, int]:
        """(reviewed, in_scope) project counts for the coverage KPI.
        "In scope" is every project with at least one assessment (per the
        product decision: no separate system registry); "reviewed" is the
        subset of those with at least one successful run of `skill_id`.
        """
        in_scope = self._conn.execute(
            "SELECT COUNT(DISTINCT project_id) c FROM assessments"
        ).fetchone()["c"]
        reviewed = self._conn.execute(
            "SELECT COUNT(DISTINCT runs.project_id) c FROM runs "
            "JOIN assessments ON assessments.project_id = runs.project_id "
            "WHERE runs.skill_id = ? AND runs.status = 'success'",
            (skill_id,),
        ).fetchone()["c"]
        return (reviewed, in_scope)

    def unreviewed_and_stale_projects(self, skill_id: str, *, stale_days: int = 365) -> list[dict]:
        """Projects with an assessment (i.e. in scope) that either have
        never had a successful run of `skill_id`, or whose most recent one
        is older than `stale_days`. One row per project, most urgent
        (never reviewed, then oldest) first.
        """
        projects = self._conn.execute(
            "SELECT DISTINCT projects.id, projects.display_name, projects.kind, projects.last_run_at "
            "FROM projects JOIN assessments ON assessments.project_id = projects.id"
        ).fetchall()

        now = datetime.now(timezone.utc)
        results = []
        for project in projects:
            latest = self._conn.execute(
                "SELECT started_at FROM runs WHERE project_id = ? AND skill_id = ? AND status = 'success' "
                "ORDER BY started_at DESC LIMIT 1",
                (project["id"], skill_id),
            ).fetchone()
            if latest is None:
                results.append(
                    {
                        "project_id": project["id"],
                        "project_display_name": project["display_name"],
                        "project_kind": project["kind"],
                        "state": "never_reviewed",
                        "last_activity_at": project["last_run_at"],
                        "last_reviewed_at": None,
                        "days_since_review": None,
                    }
                )
                continue
            try:
                started = datetime.fromisoformat(latest["started_at"])
            except ValueError:
                continue
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            days_since = (now - started).total_seconds() / 86400
            if days_since > stale_days:
                results.append(
                    {
                        "project_id": project["id"],
                        "project_display_name": project["display_name"],
                        "project_kind": project["kind"],
                        "state": "stale",
                        "last_activity_at": project["last_run_at"],
                        "last_reviewed_at": latest["started_at"],
                        "days_since_review": round(days_since),
                    }
                )

        results.sort(
            key=lambda r: (r["state"] != "never_reviewed", -(r["days_since_review"] or 10**9))
        )
        return results

    # ---------- post-build findings (threats a model missed) ----------

    def _row_to_post_build_finding(self, row: sqlite3.Row) -> PostBuildFindingRecord:
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        return PostBuildFindingRecord(project_display_name=project_display_name, **data)

    def create_post_build_finding(
        self,
        *,
        project_id: int,
        title: str,
        discovered_at: str,
        run_id: int | None = None,
        description: str | None = None,
        discovered_by: str | None = None,
    ) -> int:
        cur = self._conn.execute(
            "INSERT INTO post_build_findings (project_id, run_id, title, description, discovered_by, "
            "discovered_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (project_id, run_id, title, description, discovered_by, discovered_at, _now()),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_post_build_finding(self, finding_id: int) -> PostBuildFindingRecord | None:
        row = self._conn.execute(
            "SELECT post_build_findings.*, projects.display_name FROM post_build_findings "
            "JOIN projects ON projects.id = post_build_findings.project_id WHERE post_build_findings.id = ?",
            (finding_id,),
        ).fetchone()
        return self._row_to_post_build_finding(row) if row else None

    def list_post_build_findings(
        self, *, project_id: int | None = None, limit: int = 500, offset: int = 0
    ) -> list[PostBuildFindingRecord]:
        query = (
            "SELECT post_build_findings.*, projects.display_name FROM post_build_findings "
            "JOIN projects ON projects.id = post_build_findings.project_id WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND post_build_findings.project_id = ?"
            params.append(project_id)
        query += " ORDER BY post_build_findings.discovered_at DESC, post_build_findings.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_post_build_finding(row) for row in rows]

    def count_post_build_findings(self, *, project_id: int | None = None) -> int:
        query = "SELECT COUNT(*) c FROM post_build_findings WHERE 1=1"
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        return self._conn.execute(query, params).fetchone()["c"]

    def delete_post_build_finding(self, finding_id: int) -> None:
        self._conn.execute("DELETE FROM post_build_findings WHERE id = ?", (finding_id,))
        self._conn.commit()

    def post_build_findings_count(self, *, since_days: int | None = None) -> int:
        if since_days is None:
            return self._conn.execute("SELECT COUNT(*) c FROM post_build_findings").fetchone()["c"]
        cutoff = (datetime.now(timezone.utc) - timedelta(days=since_days)).isoformat()
        return self._conn.execute(
            "SELECT COUNT(*) c FROM post_build_findings WHERE discovered_at >= ?", (cutoff,)
        ).fetchone()["c"]

    # ---------- threat acceptances (the human loop-back on a threat's disposition) ----------

    def _row_to_threat_acceptance(self, row: sqlite3.Row) -> ThreatAcceptanceRecord:
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        return ThreatAcceptanceRecord(project_display_name=project_display_name, **data)

    def create_threat_acceptance(
        self,
        *,
        project_id: int,
        threat_ref: str,
        title: str,
        justification: str,
        accepted_by: str,
        run_id: int | None = None,
        expires_at: str | None = None,
        status: str = "active",
    ) -> int:
        now = _now()
        cur = self._conn.execute(
            "INSERT INTO threat_acceptances (project_id, run_id, threat_ref, title, justification, "
            "accepted_by, status, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (project_id, run_id, threat_ref, title, justification, accepted_by, status, expires_at, now, now),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_threat_acceptance(self, acceptance_id: int) -> ThreatAcceptanceRecord | None:
        row = self._conn.execute(
            "SELECT threat_acceptances.*, projects.display_name FROM threat_acceptances "
            "JOIN projects ON projects.id = threat_acceptances.project_id WHERE threat_acceptances.id = ?",
            (acceptance_id,),
        ).fetchone()
        return self._row_to_threat_acceptance(row) if row else None

    def list_threat_acceptances(
        self,
        *,
        project_id: int | None = None,
        status: str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[ThreatAcceptanceRecord]:
        query = (
            "SELECT threat_acceptances.*, projects.display_name FROM threat_acceptances "
            "JOIN projects ON projects.id = threat_acceptances.project_id WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += " AND threat_acceptances.project_id = ?"
            params.append(project_id)
        if status is not None:
            query += " AND threat_acceptances.status = ?"
            params.append(status)
        query += " ORDER BY threat_acceptances.created_at DESC, threat_acceptances.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_threat_acceptance(row) for row in rows]

    def count_threat_acceptances(
        self, *, project_id: int | None = None, status: str | None = None
    ) -> int:
        query = "SELECT COUNT(*) c FROM threat_acceptances WHERE 1=1"
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        return self._conn.execute(query, params).fetchone()["c"]

    def update_threat_acceptance(self, acceptance_id: int, **fields: object) -> None:
        if not fields:
            return
        allowed = {"title", "justification", "accepted_by", "status", "expires_at"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Unknown threat acceptance field(s): {sorted(unknown)}")
        set_clause = ", ".join(f"{k} = ?" for k in fields) + ", updated_at = ?"
        params = [*fields.values(), _now(), acceptance_id]
        self._conn.execute(f"UPDATE threat_acceptances SET {set_clause} WHERE id = ?", params)  # nosec B608 -- column names from allowed whitelist above
        self._conn.commit()

    def delete_threat_acceptance(self, acceptance_id: int) -> None:
        self._conn.execute("DELETE FROM threat_acceptances WHERE id = ?", (acceptance_id,))
        self._conn.commit()

    # ---------- OSV.dev vulnerability lookups (cache) ----------

    def upsert_osv_lookup(self, *, ecosystem: str, package: str, version: str, vulns: list[dict]) -> None:
        """Caches (or refreshes) one OSV.dev lookup result. `vulns == []` is
        a real, cacheable "queried this and it's clean" result, not a
        missing entry -- see osv.py for the TTL that eventually re-checks
        it rather than trusting "clean" forever.
        """
        now = _now()
        self._conn.execute(
            "INSERT INTO osv_lookups (ecosystem, package, version, vulns_json, queried_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(ecosystem, package, version) DO UPDATE SET vulns_json = excluded.vulns_json, "
            "queried_at = excluded.queried_at",
            (ecosystem, package, version, json.dumps(vulns), now),
        )
        self._conn.commit()

    def osv_lookup_map(self) -> dict[tuple[str, str, str], OsvLookupRecord]:
        """Every cached OSV lookup, keyed by (ecosystem, package, version).
        One full-table read rather than N per-row queries -- this table
        stays small (bounded by distinct dependency triples ever flagged,
        not by run count), matching the "recompute fresh every request"
        philosophy the other dashboards already use for report parsing.

        Leaves out rows for a version range or placeholder, which older
        releases cached: they hold the package's whole advisory history.
        """
        rows = self._conn.execute("SELECT * FROM osv_lookups").fetchall()
        result = {}
        for row in rows:
            data = dict(row)
            if not is_exact_version(data["version"]):
                continue
            vulns = json.loads(data.pop("vulns_json"))
            data.pop("id", None)
            record = OsvLookupRecord(vulns=vulns, **data)
            result[(record.ecosystem, record.package, record.version)] = record
        return result

    # ---------- SAST findings (persistent per-finding open/closed lifecycle) ----------

    def _row_to_sast_finding(self, row: sqlite3.Row) -> SastFindingRecord:
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        return SastFindingRecord(project_display_name=project_display_name, **data)

    def upsert_sast_finding(
        self,
        *,
        project_id: int,
        fingerprint: str,
        current_ref: str,
        title: str,
        severity: str,
        cwe: str | None,
        owasp: str | None,
        verdict: str | None,
        location_file: str,
        location_line: str | None,
        cvss_vector: str | None,
        cvss_score: float | None,
        run_id: int,
        description: str | None = None,
        recommendation: str | None = None,
        code_region_hash: str | None = None,
        locations: str | None = None,
        language: str | None = None,
        framework: str | None = None,
        construct: str | None = None,
    ) -> None:
        """Inserts a newly-seen finding as open, or -- on a conflicting
        (project_id, fingerprint) -- refreshes it from this run's report
        and reopens it if it had been closed. `first_seen_run_id`/
        `first_seen_at` are only ever set on the initial insert: a
        fingerprint that reappears after being closed keeps its original
        first-seen date rather than looking like a brand-new finding.
        """
        now = _now()
        self._conn.execute(
            "INSERT INTO sast_findings (project_id, fingerprint, current_ref, title, severity, cwe, "
            "owasp, verdict, location_file, location_line, locations, code_region_hash, language, framework, "
            "construct, cvss_vector, cvss_score, "
            "description, recommendation, status, first_seen_run_id, first_seen_at, last_seen_run_id, "
            "last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?) "
            "ON CONFLICT(project_id, fingerprint) DO UPDATE SET "
            "current_ref = excluded.current_ref, title = excluded.title, severity = excluded.severity, "
            "cwe = excluded.cwe, owasp = excluded.owasp, verdict = excluded.verdict, "
            "location_file = excluded.location_file, location_line = excluded.location_line, "
            "locations = excluded.locations, code_region_hash = excluded.code_region_hash, "
            "language = excluded.language, framework = excluded.framework, construct = excluded.construct, "
            "cvss_vector = excluded.cvss_vector, cvss_score = excluded.cvss_score, "
            "description = excluded.description, recommendation = excluded.recommendation, status = 'open', "
            "last_seen_run_id = excluded.last_seen_run_id, last_seen_at = excluded.last_seen_at, "
            "closed_in_run_id = NULL, closed_at = NULL",
            (
                project_id, fingerprint, current_ref, title, severity, cwe, owasp, verdict,
                location_file, location_line, locations, code_region_hash, language, framework, construct,
                cvss_vector, cvss_score, description, recommendation, run_id, now, run_id, now,
            ),
        )
        self._conn.commit()

    def rekey_open_sast_fingerprint(
        self, *, project_id: int, old_fingerprint: str, new_fingerprint: str
    ) -> None:
        """Upgrade an open row from a legacy fingerprint to a region-aware key.

        No-op when the new key already exists or the old row is missing/closed.
        """
        self._rekey_open_fingerprint(
            "sast_findings", project_id=project_id, old_fingerprint=old_fingerprint, new_fingerprint=new_fingerprint
        )

    def rekey_open_secret_fingerprint(
        self, *, project_id: int, old_fingerprint: str, new_fingerprint: str
    ) -> None:
        """rekey_open_sast_fingerprint for secret_findings (#112)."""
        self._rekey_open_fingerprint(
            "secret_findings", project_id=project_id, old_fingerprint=old_fingerprint, new_fingerprint=new_fingerprint
        )

    def rekey_open_sca_fingerprint(
        self, *, project_id: int, old_fingerprint: str, new_fingerprint: str
    ) -> None:
        """rekey_open_sast_fingerprint for sca_findings."""
        self._rekey_open_fingerprint(
            "sca_findings", project_id=project_id, old_fingerprint=old_fingerprint, new_fingerprint=new_fingerprint
        )

    def _rekey_open_fingerprint(
        self, table: str, *, project_id: int, old_fingerprint: str, new_fingerprint: str
    ) -> None:
        if old_fingerprint == new_fingerprint:
            return
        exists = self._conn.execute(
            f"SELECT 1 FROM {table} WHERE project_id = ? AND fingerprint = ?",  # nosec B608 -- table from a fixed set
            (project_id, new_fingerprint),
        ).fetchone()
        if exists:
            return
        self._conn.execute(
            f"UPDATE {table} SET fingerprint = ? "  # nosec B608 -- table from a fixed set
            "WHERE project_id = ? AND fingerprint = ? AND status = 'open'",
            (new_fingerprint, project_id, old_fingerprint),
        )
        self._conn.commit()

    def close_stale_sast_findings(
        self,
        *,
        project_id: int,
        run_id: int,
        seen_fingerprints: list[str],
        closed_at: str,
        only_files: list[str] | None = None,
    ) -> None:
        """Closes every currently-open finding for this project NOT among
        `seen_fingerprints` -- i.e. whatever this run's Findings Register
        didn't re-report. Called once per successful sast run, after every
        row from that run has been upserted via upsert_sast_finding.
        """
        self.close_stale_findings(
            "sast",
            project_id=project_id,
            run_id=run_id,
            seen_fingerprints=seen_fingerprints,
            closed_at=closed_at,
            only_files=only_files,
        )

    def close_stale_findings(
        self,
        skill_id: str,
        *,
        project_id: int,
        run_id: int,
        seen_fingerprints: list[str],
        closed_at: str,
        only_files: list[str] | None = None,
    ) -> None:
        """close_stale_sast_findings for any of the _FINDINGS_TABLES.

        `only_files` is the scope of an incremental scan (Memory Bank): only
        findings located in those files can be closed, since the run never
        looked at the rest. A table with no file column (SCA) closes nothing
        for an incremental run, because its findings can't be placed in or
        out of the scope.
        """
        table = _FINDINGS_TABLES[skill_id]
        if only_files is not None and (table not in _FILE_SCOPED_TABLES or not only_files):
            return
        query = (
            f"UPDATE {table} SET status = 'closed', closed_in_run_id = ?, closed_at = ? "  # nosec B608 -- table from a fixed dict, placeholders are ? binds
            "WHERE project_id = ? AND status = 'open'"
        )
        params: list[object] = [run_id, closed_at, project_id]
        if seen_fingerprints:
            query += f" AND fingerprint NOT IN ({','.join('?' * len(seen_fingerprints))})"
            params.extend(seen_fingerprints)
        if only_files is not None:
            # Matched in Python, not SQL: SQLite's LOWER() only folds ASCII, so
            # a finding in "Übersicht.py" would never match its own path.
            scope = {_normalize_path(path) for path in only_files}
            rows = self._conn.execute(
                f"SELECT DISTINCT location_file FROM {table} WHERE project_id = ? AND status = 'open'",  # nosec B608 -- table from a fixed dict
                (project_id,),
            )
            in_scope = [row["location_file"] for row in rows if _normalize_path(row["location_file"] or "") in scope]
            query += f" AND location_file IN ({','.join('?' * len(in_scope))})"
            params.extend(in_scope)
        self._conn.execute(query, params)
        self._conn.commit()

    def _upsert_finding(
        self, table: str, *, project_id: int, fingerprint: str, run_id: int, fields: dict[str, object]
    ) -> None:
        """Generic form of upsert_sast_finding's lifecycle semantics: insert
        as open, or refresh every field and reopen on a repeat fingerprint,
        never touching first_seen_*. `fields` keys are column names chosen
        by this module's own callers, never user input."""
        now = _now()
        columns = list(fields)
        insert_columns = ["project_id", "fingerprint", *columns, "status", "first_seen_run_id",
                          "first_seen_at", "last_seen_run_id", "last_seen_at"]
        placeholders = ", ".join("?" for _ in insert_columns)
        updates = ", ".join(f"{column} = excluded.{column}" for column in columns)
        self._conn.execute(
            f"INSERT INTO {table} ({', '.join(insert_columns)}) VALUES ({placeholders}) "  # nosec B608 -- fixed table/column names, values are ? binds
            f"ON CONFLICT(project_id, fingerprint) DO UPDATE SET {updates}, status = 'open', "
            "last_seen_run_id = excluded.last_seen_run_id, last_seen_at = excluded.last_seen_at, "
            "closed_in_run_id = NULL, closed_at = NULL",
            (project_id, fingerprint, *fields.values(), "open", run_id, now, run_id, now),
        )
        self._conn.commit()

    def upsert_sca_finding(
        self,
        *,
        project_id: int,
        fingerprint: str,
        run_id: int,
        current_ref: str,
        package: str,
        severity: str,
        version: str | None = None,
        ecosystem: str | None = None,
        issue: str | None = None,
        reachability: str | None = None,
        fixed_in: str | None = None,
        cve: str | None = None,
        reachability_evidence: str | None = None,
        recommendation: str | None = None,
        language: str | None = None,
        framework: str | None = None,
        construct: str | None = None,
    ) -> None:
        self._upsert_finding(
            "sca_findings",
            project_id=project_id,
            fingerprint=fingerprint,
            run_id=run_id,
            fields={
                "current_ref": current_ref, "package": package, "version": version, "ecosystem": ecosystem,
                "issue": issue, "severity": severity, "reachability": reachability, "fixed_in": fixed_in,
                "cve": cve, "reachability_evidence": reachability_evidence, "recommendation": recommendation,
                "language": language, "framework": framework, "construct": construct,
            },
        )

    def upsert_secret_finding(
        self,
        *,
        project_id: int,
        fingerprint: str,
        run_id: int,
        current_ref: str,
        secret_type: str,
        location_file: str,
        severity: str,
        location_line: str | None = None,
        locations: str | None = None,
        code_region_hash: str | None = None,
        source: str | None = None,
        validity: str | None = None,
        evidence: str | None = None,
        exposure: str | None = None,
        remediation: str | None = None,
        language: str | None = None,
        framework: str | None = None,
        construct: str | None = None,
    ) -> None:
        self._upsert_finding(
            "secret_findings",
            project_id=project_id,
            fingerprint=fingerprint,
            run_id=run_id,
            fields={
                "current_ref": current_ref, "secret_type": secret_type, "location_file": location_file,
                "location_line": location_line, "locations": locations, "code_region_hash": code_region_hash,
                "source": source,
                "validity": validity, "severity": severity, "evidence": evidence, "exposure": exposure,
                "remediation": remediation, "language": language, "framework": framework,
                "construct": construct,
            },
        )

    def _list_findings(
        self, table: str, *, project_id: int | None, status: str | None, limit: int, offset: int = 0
    ) -> list[sqlite3.Row]:
        query = (
            f"SELECT {table}.*, projects.display_name FROM {table} "  # nosec B608 -- table from a fixed dict
            f"JOIN projects ON projects.id = {table}.project_id WHERE 1=1"
        )
        params: list[object] = []
        if project_id is not None:
            query += f" AND {table}.project_id = ?"
            params.append(project_id)
        if status is not None:
            query += f" AND {table}.status = ?"
            params.append(status)
        query += f" ORDER BY {table}.last_seen_at DESC, {table}.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        return self._conn.execute(query, params).fetchall()

    def _count_findings(
        self, table: str, *, project_id: int | None, status: str | None
    ) -> int:
        query = f"SELECT COUNT(*) c FROM {table} WHERE 1=1"  # nosec B608 -- table from a fixed dict
        params: list[object] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        return self._conn.execute(query, params).fetchone()["c"]

    def list_sca_findings(
        self,
        *,
        project_id: int | None = None,
        status: str | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[ScaFindingRecord]:
        rows = self._list_findings(
            "sca_findings", project_id=project_id, status=status, limit=limit, offset=offset
        )
        return [self._row_to_finding(ScaFindingRecord, row) for row in rows]

    def count_sca_findings(
        self, *, project_id: int | None = None, status: str | None = None
    ) -> int:
        return self._count_findings("sca_findings", project_id=project_id, status=status)

    def list_secret_findings(
        self,
        *,
        project_id: int | None = None,
        status: str | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[SecretFindingRecord]:
        rows = self._list_findings(
            "secret_findings", project_id=project_id, status=status, limit=limit, offset=offset
        )
        return [self._row_to_finding(SecretFindingRecord, row) for row in rows]

    def count_secret_findings(
        self, *, project_id: int | None = None, status: str | None = None
    ) -> int:
        return self._count_findings("secret_findings", project_id=project_id, status=status)

    @staticmethod
    def _row_to_finding(record_cls, row: sqlite3.Row):
        data = dict(row)
        project_display_name = data.pop("display_name", None)
        return record_cls(project_display_name=project_display_name, **data)

    def list_structured_findings(
        self,
        *,
        skill_ids: list[str] | None = None,
        project_id: int | None = None,
        status: str | None = None,
        limit: int = 100_000,
    ) -> list[tuple[str, dict]]:
        """(skill_id, row-as-dict) across every findings table, for
        `secfoo findings export`. Plain dicts rather than records so the
        exporter can emit whatever columns a table has without a per-table
        mapping."""
        result: list[tuple[str, dict]] = []
        for skill_id, table in _FINDINGS_TABLES.items():
            if skill_ids and skill_id not in skill_ids:
                continue
            for row in self._list_findings(table, project_id=project_id, status=status, limit=limit):
                result.append((skill_id, dict(row)))
        return result

    def review_sast_finding(
        self,
        finding_id: int,
        *,
        review_status: str | None,
        note: str | None = None,
        reviewed_by: str | None = None,
    ) -> None:
        """Records (or, with review_status=None, clears) a reviewer's
        sign-off on one finding. Accepting a risk needs a reason -- a bare
        "accepted" with nothing behind it is exactly what an auditor flags.
        """
        if review_status is not None and review_status not in SAST_REVIEW_STATUSES:
            raise ValueError(f"unknown review status {review_status!r}")
        if review_status == "accepted_risk" and not (note or "").strip():
            raise ValueError("accepting a risk needs a reason")
        self._conn.execute(
            "UPDATE sast_findings SET review_status = ?, review_note = ?, reviewed_by = ?, reviewed_at = ? "
            "WHERE id = ?",
            (
                review_status,
                (note or "").strip() or None if review_status else None,
                (reviewed_by or "").strip() or None if review_status else None,
                _now() if review_status else None,
                finding_id,
            ),
        )
        self._conn.commit()

    @staticmethod
    def _sast_where(
        *,
        project_id: int | None,
        status: str | None,
        search: str | None,
        severity: str | None,
        found_from: str | None,
        found_to: str | None,
    ) -> tuple[str, list[object]]:
        clauses: list[str] = ["1=1"]
        params: list[object] = []
        if project_id is not None:
            clauses.append("sast_findings.project_id = ?")
            params.append(project_id)
        if status is not None:
            clauses.append("sast_findings.status = ?")
            params.append(status)
        if search:
            clauses.append(
                "(sast_findings.title LIKE ? OR sast_findings.cwe LIKE ? "
                "OR sast_findings.location_file LIKE ?)"
            )
            like = f"%{search}%"
            params.extend([like, like, like])
        if severity:
            sev = severity.strip().lower()
            if sev in ("info", "informational"):
                clauses.append("LOWER(TRIM(sast_findings.severity)) IN ('info', 'informational')")
            elif sev:
                clauses.append("LOWER(TRIM(sast_findings.severity)) = ?")
                params.append(sev)
        if found_from:
            clauses.append("substr(sast_findings.first_seen_at, 1, 10) >= ?")
            params.append(found_from)
        if found_to:
            clauses.append("substr(sast_findings.first_seen_at, 1, 10) <= ?")
            params.append(found_to)
        return " AND ".join(clauses), params

    def list_sast_findings(
        self,
        *,
        project_id: int | None = None,
        status: str | None = None,
        search: str | None = None,
        severity: str | None = None,
        found_from: str | None = None,
        found_to: str | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[SastFindingRecord]:
        """Backs the SAST dashboard's Open/Closed tabs + search directly
        against this persistent table -- deliberately NOT re-parsing report
        text at read time, unlike every other activity dashboard in this
        app. See sast_findings' schema.sql comment for why this one
        feature needs real state instead of fresh-derived-every-request.
        """
        where, params = self._sast_where(
            project_id=project_id,
            status=status,
            search=search,
            severity=severity,
            found_from=found_from,
            found_to=found_to,
        )
        query = (
            "SELECT sast_findings.*, projects.display_name FROM sast_findings "  # nosec B608 -- fixed clauses with ? binds
            f"JOIN projects ON projects.id = sast_findings.project_id WHERE {where} "
            "ORDER BY sast_findings.cvss_score DESC, sast_findings.last_seen_at DESC, "
            "sast_findings.id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_sast_finding(row) for row in rows]

    def count_sast_findings(
        self,
        *,
        project_id: int | None = None,
        status: str | None = None,
        search: str | None = None,
        severity: str | None = None,
        found_from: str | None = None,
        found_to: str | None = None,
    ) -> int:
        where, params = self._sast_where(
            project_id=project_id,
            status=status,
            search=search,
            severity=severity,
            found_from=found_from,
            found_to=found_to,
        )
        query = f"SELECT COUNT(*) c FROM sast_findings WHERE {where}"  # nosec B608 -- fixed clauses with ? binds
        return self._conn.execute(query, params).fetchone()["c"]

    # ---------- Findings baseline (#109) ----------

    def replace_project_baseline(self, *, project_id: int, entries: list[dict]) -> None:
        """Persist active baseline acknowledgments for `project_id` so dashboards
        mark matching findings as Accepted in baseline."""
        now = _now()
        self._conn.execute("DELETE FROM finding_baselines WHERE project_id = ?", (project_id,))
        for entry in entries:
            fp = str(entry.get("fingerprint") or "").strip()
            if not fp:
                continue
            self._conn.execute(
                "INSERT INTO finding_baselines (project_id, fingerprint, skill_id, reason, expires, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(project_id, fingerprint) DO UPDATE SET skill_id = excluded.skill_id, "
                "reason = excluded.reason, expires = excluded.expires, updated_at = excluded.updated_at",
                (
                    project_id,
                    fp,
                    str(entry.get("skill") or entry.get("skill_id") or ""),
                    entry.get("reason"),
                    entry.get("expires"),
                    now,
                ),
            )
        self._conn.commit()

    def baseline_map(
        self, *, project_id: int | None = None, today: date | None = None
    ) -> dict[tuple[int, str], dict]:
        """Map `(project_id, fingerprint)` -> active (unexpired) baseline metadata."""
        ref_day = today or datetime.now(timezone.utc).date()
        query = "SELECT project_id, fingerprint, skill_id, reason, expires FROM finding_baselines"
        params: list[object] = []
        if project_id is not None:
            query += " WHERE project_id = ?"
            params.append(project_id)
        rows = self._conn.execute(query, params).fetchall()
        result: dict[tuple[int, str], dict] = {}
        for row in rows:
            exp = row["expires"]
            if exp:
                try:
                    if date.fromisoformat(exp) < ref_day:
                        continue
                except ValueError:
                    continue
            result[(row["project_id"], row["fingerprint"])] = {
                "skill_id": row["skill_id"],
                "reason": row["reason"],
                "expires": exp,
            }
        return result

    def list_findings_for_baseline(
        self,
        *,
        skill_ids: list[str] | None = None,
        project_id: int | None = None,
        status: str | None = None,
    ) -> list[dict]:
        """Collect normalized finding dicts across structured findings tables (plus
        generic_findings when present) for `baseline write/check`."""
        items: list[dict] = []
        for skill_id, row in self.list_structured_findings(
            skill_ids=skill_ids, project_id=project_id, status=status
        ):
            if skill_id == "sca-reachability":
                title = f"{row.get('package')}@{row.get('version') or '?'}: {row.get('issue') or row.get('cve') or ''}".strip()
            else:
                title = row.get("title") or row.get("secret_type") or skill_id
            items.append(
                {
                    "fingerprint": row["fingerprint"],
                    "skill": skill_id,
                    "severity": str(row.get("severity") or "").lower(),
                    "title": str(title),
                    "status": row.get("status", "open"),
                    "project_id": row.get("project_id"),
                }
            )
        has_generic = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'generic_findings'"
        ).fetchone()
        if has_generic is not None:
            query = "SELECT project_id, skill_id, fingerprint, title, severity, status FROM generic_findings WHERE 1=1"
            params: list[object] = []
            if project_id is not None:
                query += " AND project_id = ?"
                params.append(project_id)
            if status is not None:
                query += " AND status = ?"
                params.append(status)
            if skill_ids:
                query += f" AND skill_id IN ({','.join('?' * len(skill_ids))})"  # nosec B608 -- fixed placeholders
                params.extend(skill_ids)
            for row in self._conn.execute(query, params).fetchall():
                items.append(
                    {
                        "fingerprint": row["fingerprint"],
                        "skill": row["skill_id"],
                        "severity": str(row["severity"] or "").lower(),
                        "title": str(row["title"] or ""),
                        "status": row["status"],
                        "project_id": row["project_id"],
                    }
                )
        return items

    # ---------- Generic findings (#92: custom & contract-based skills) ----------

    def upsert_generic_finding(
        self,
        *,
        project_id: int,
        skill_id: str,
        fingerprint: str,
        run_id: int,
        finding_ref: str,
        title: str,
        severity: str,
        cwe: str = "",
        verdict: str = "",
        body: str = "",
        seen_at: str | None = None,
    ) -> None:
        now = seen_at or _now()
        self._conn.execute(
            "INSERT INTO generic_findings "
            "(project_id, skill_id, fingerprint, finding_ref, title, severity, cwe, verdict, body, "
            "status, first_seen_run_id, first_seen_at, last_seen_run_id, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?) "
            "ON CONFLICT(project_id, skill_id, fingerprint) DO UPDATE SET "
            "finding_ref = excluded.finding_ref, title = excluded.title, severity = excluded.severity, "
            "cwe = excluded.cwe, verdict = excluded.verdict, body = excluded.body, status = 'open', "
            "last_seen_run_id = excluded.last_seen_run_id, last_seen_at = excluded.last_seen_at, "
            "closed_in_run_id = NULL, closed_at = NULL",
            (
                project_id,
                skill_id,
                fingerprint,
                finding_ref,
                title,
                severity,
                cwe,
                verdict,
                body,
                run_id,
                now,
                run_id,
                now,
            ),
        )
        self._conn.commit()

    def close_stale_generic_findings(
        self,
        *,
        skill_id: str,
        project_id: int,
        run_id: int,
        seen_fingerprints: list[str],
        closed_at: str | None = None,
    ) -> None:
        now = closed_at or _now()
        query = (
            "UPDATE generic_findings SET status = 'closed', closed_in_run_id = ?, closed_at = ? "
            "WHERE project_id = ? AND skill_id = ? AND status = 'open'"
        )
        params: list[object] = [run_id, now, project_id, skill_id]
        if seen_fingerprints:
            query += f" AND fingerprint NOT IN ({','.join('?' * len(seen_fingerprints))})"  # nosec B608 -- placeholders are ? binds
            params.extend(seen_fingerprints)
        self._conn.execute(query, params)
        self._conn.commit()

    def list_generic_findings(
        self,
        *,
        skill_id: str | None = None,
        project_id: int | None = None,
        status: str | None = None,
        severity: str | None = None,
        verdict: str | None = None,
        search: str | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[GenericFindingRecord]:
        """List findings newest-first, optionally filtered in SQL.

        `severity` is the normalized key (see `normalize_generic_severity`),
        `verdict` matches case-insensitively, and `search` is a substring of
        the title, CWE, verdict, finding ref or project name. Pushing these
        filters into SQL lets the register page with LIMIT/OFFSET instead of
        loading every finding and filtering in Python (#400).
        """
        query = (
            "SELECT generic_findings.*, projects.display_name FROM generic_findings "
            "JOIN projects ON projects.id = generic_findings.project_id WHERE 1=1"
        )
        params: list[object] = []
        query, params = self._generic_finding_filters(
            query,
            params,
            skill_id=skill_id,
            project_id=project_id,
            status=status,
            severity=severity,
            verdict=verdict,
            search=search,
        )
        query += " ORDER BY generic_findings.last_seen_at DESC, generic_findings.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, max(0, offset)])
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_finding(GenericFindingRecord, row) for row in rows]

    def count_generic_findings(
        self,
        *,
        skill_id: str | None = None,
        project_id: int | None = None,
        status: str | None = None,
        severity: str | None = None,
        verdict: str | None = None,
        search: str | None = None,
    ) -> int:
        """Count findings matching the same filters as `list_generic_findings`."""
        query = (
            "SELECT COUNT(*) c FROM generic_findings "
            "JOIN projects ON projects.id = generic_findings.project_id WHERE 1=1"
        )
        params: list[object] = []
        query, params = self._generic_finding_filters(
            query,
            params,
            skill_id=skill_id,
            project_id=project_id,
            status=status,
            severity=severity,
            verdict=verdict,
            search=search,
        )
        return self._conn.execute(query, params).fetchone()["c"]

    def _generic_finding_filters(
        self,
        query: str,
        params: list[object],
        *,
        skill_id: str | None,
        project_id: int | None,
        status: str | None,
        severity: str | None,
        verdict: str | None,
        search: str | None,
    ) -> tuple[str, list[object]]:
        """Shared WHERE clauses for listing and counting generic findings.

        Mirrors `normalize_generic_severity` in SQL (trim, lowercase,
        "informational" -> "info", empty -> "unknown") so the filtered
        register matches what the dashboard counts.
        """
        if skill_id is not None:
            query += " AND generic_findings.skill_id = ?"
            params.append(skill_id)
        if project_id is not None:
            query += " AND generic_findings.project_id = ?"
            params.append(project_id)
        if status is not None:
            query += " AND generic_findings.status = ?"
            params.append(status)
        if severity:
            query += (
                " AND (CASE LOWER(TRIM(COALESCE(generic_findings.severity, ''), ' `*'))"
                " WHEN '' THEN 'unknown'"
                " WHEN 'informational' THEN 'info'"
                " ELSE LOWER(TRIM(COALESCE(generic_findings.severity, ''), ' `*')) END) = ?"
            )
            params.append(severity.strip().lower())
        if verdict:
            query += " AND LOWER(COALESCE(generic_findings.verdict, '')) = ?"
            params.append(verdict.strip().lower())
        if search:
            like = _like_pattern(search.strip())
            query += (
                " AND (LOWER(COALESCE(generic_findings.title, '')) LIKE ? ESCAPE '\\'"
                " OR LOWER(COALESCE(generic_findings.cwe, '')) LIKE ? ESCAPE '\\'"
                " OR LOWER(COALESCE(generic_findings.verdict, '')) LIKE ? ESCAPE '\\'"
                " OR LOWER(COALESCE(generic_findings.finding_ref, '')) LIKE ? ESCAPE '\\'"
                " OR LOWER(COALESCE(projects.display_name, '')) LIKE ? ESCAPE '\\')"
            )
            params.extend([like] * 5)
        return query, params

    def generic_finding_severity_counts(self, skill_id: str) -> list[tuple[str, str, int]]:
        """`(severity, status, count)` rows for one skill, grouped in SQL.

        The dashboard builds its severity buckets and open/closed counters
        from these aggregates instead of loading every finding (#400).
        """
        rows = self._conn.execute(
            "SELECT severity, status, COUNT(*) c FROM generic_findings "
            "WHERE skill_id = ? GROUP BY severity, status",
            (skill_id,),
        ).fetchall()
        return [(row["severity"] or "", row["status"] or "", row["c"]) for row in rows]

    def generic_finding_verdicts(self, skill_id: str) -> list[str]:
        """Distinct non-empty verdicts recorded for a skill, sorted for the filter dropdown."""
        rows = self._conn.execute(
            "SELECT DISTINCT verdict FROM generic_findings "
            "WHERE skill_id = ? AND verdict IS NOT NULL AND verdict != '' ORDER BY verdict",
            (skill_id,),
        ).fetchall()
        return [row["verdict"] for row in rows]

    def get_generic_finding(
        self, skill_id: str, finding_key: str, *, project_id: int | None = None
    ) -> GenericFindingRecord | None:
        base = (
            "SELECT generic_findings.*, projects.display_name FROM generic_findings "
            "JOIN projects ON projects.id = generic_findings.project_id "
            "WHERE generic_findings.skill_id = ?"
        )
        params: list[object] = [skill_id]
        if project_id is not None:
            base += " AND generic_findings.project_id = ?"
            params.append(project_id)
        row = self._conn.execute(base + " AND generic_findings.fingerprint = ? LIMIT 1", [*params, finding_key]).fetchone()
        if row is None and finding_key.isdigit():
            row = self._conn.execute(base + " AND generic_findings.id = ? LIMIT 1", [*params, int(finding_key)]).fetchone()
        return self._row_to_finding(GenericFindingRecord, row) if row is not None else None
