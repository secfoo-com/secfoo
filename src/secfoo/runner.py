"""Orchestrates skill x target x agent: resolves the target, renders each
skill's prompt, invokes the chosen agent adapter, and persists results.

Selected skills run concurrently (one thread per skill, bounded by how many
skills were selected) rather than one after another, since each is an
independent read-only pass over the same target and the slow part is
waiting on an external agent CLI, not local CPU work.
"""

from __future__ import annotations

import logging
import re
import time
import traceback
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from secfoo import cloud, cvss, memory, osv
from secfoo.agents.registry import get_adapter
from secfoo.aibom import ai_bom_brief_section
from secfoo.config import ensure_store_dirs, run_dir
from secfoo.context_brief import build_context_brief
from secfoo.context_sources import ContextSource
from secfoo.report import sca as sca_report
from secfoo.report import secret_scanning as secret_report
from secfoo.report.context_coverage import CoverageRecord, coverage_for_run
from secfoo.report.generic import extract_generic_report
from secfoo.report.markdown import (
    MalformedReportError,
    detail_blocks,
    parse_report,
    strip_preamble,
)
from secfoo.report.markdown import section as report_section
from secfoo.report.responsible_ai import SKILL_ID as RESPONSIBLE_AI_SKILL_ID
from secfoo.report.responsible_ai import parse_responsible_ai_report
from secfoo.report.sast import SKILL_ID as SAST_SKILL_ID
from secfoo.report.sast import findings_with_fingerprints, parse_locations
from secfoo.report.sca import SKILL_ID as SCA_SKILL_ID
from secfoo.report.sca import osv_keys_for_report
from secfoo.report.secret_scanning import SKILL_ID as SECRET_SKILL_ID
from secfoo.report.severity import SeverityCounts, count_severities
from secfoo.settings import MCPServerConfig
from secfoo.skills.loader import load_skill
from secfoo.skills.renderer import TargetContext, render_prompt
from secfoo.stack import Stack, detect_stack, language_for_ecosystem, language_for_path
from secfoo.storage.repository import SPECIALIZED_FINDINGS_OUTPUTS, RunRepository
from secfoo.targets.diff import (
    classify_finding_scope,
    extract_scope_by_id,
    extract_scope_from_block,
    normalize_scope_path,
    resolve_changed_since,
)
from secfoo.targets.forge import clone_forge
from secfoo.targets.github import clone_shallow
from secfoo.targets.resolver import ResolvedTarget, TargetKind, resolve_target

logger = logging.getLogger(__name__)

STDERR_EXCERPT_LIMIT = 2000


def _git_head_commit(path: Path) -> str | None:
    """Return the HEAD commit SHA for a git repo at `path`, or None if
    the directory isn't a git repo or git isn't available."""
    import subprocess
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception:  # broad on purpose: the commit is optional metadata; any failure is "unknown"
        logger.debug("git HEAD lookup failed", exc_info=True)
        return None


def _git_tree_dirty(path: Path) -> bool:
    """True if `path` has uncommitted or untracked changes (or git fails,
    so a caller never treats an unknown state as "nothing changed")."""
    import subprocess

    try:
        result = subprocess.run(  # nosec B603 B607 -- fixed git argv, no shell
            ["git", "-C", str(path), "status", "--porcelain", "--", "."],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return result.returncode != 0 or bool(result.stdout.strip())


def already_scanned_skills(
    *, skill_ids: list[str], target: str | None, repo: RunRepository | None = None
) -> tuple[str | None, list[str]]:
    """Memory Bank: (HEAD SHA, skills whose last successful run already
    scanned exactly this commit with a clean working tree). The CLI uses
    this to ask before repeating a scan; execute_runs never prompts, since
    it also runs under the dashboard and CI with no terminal.

    Local targets only: a GitHub target's HEAD isn't known without cloning
    it, so it always reports nothing to skip.
    """
    resolved = resolve_target(target)
    if resolved.kind is not TargetKind.LOCAL or resolved.path is None:
        return None, []
    head = _git_head_commit(resolved.path)
    if head is None or _git_tree_dirty(resolved.path):
        return head, []
    owns_repo = repo is None
    repo = repo or RunRepository()
    try:
        project_id = repo.find_project_id(resolved.display_name)
        if project_id is None:
            return head, []
        return head, [s for s in skill_ids if repo.get_last_commit(project_id=project_id, skill_id=s) == head]
    finally:
        if owns_repo:
            repo.close()


@dataclass
class RunOutcome:
    run_uuid: str
    skill_id: str
    skill_name: str
    agent_id: str
    status: str
    exit_code: int | None
    duration_seconds: float | None
    report_path: str | None
    model: str | None = None
    cost_usd: float | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    # Severity counts parsed from the report's `### [SEVERITY] Fn:` headings,
    # so CI gates (`secfoo run --fail-on`) don't have to re-read the report.
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    # Why a run that produced a report still failed (e.g. "malformed report:
    # Unclosed Markdown code fence"), so CI can tell it from an agent crash.
    failure_reason: str | None = None
    # Documentation sources provided or discovered, reconciled against the report (#125).
    context_sources: tuple[CoverageRecord, ...] = ()
    project_id: int | None = None
    findings: tuple[dict[str, str], ...] = ()
    changed_files: tuple[str, ...] | None = None


def _project_display_name(resolved: ResolvedTarget) -> str:
    if resolved.is_temporary:
        cleaned = resolved.display_name.rstrip("/")
        cleaned = cleaned.removesuffix(".git")
        match = re.search(r"(?:https?://[^/]+/|git@[^:]+:)(.+)$", cleaned)
        return match.group(1) if match else cleaned
    return Path(resolved.display_name).name or resolved.display_name


def _try_cloud_sync(repo: RunRepository, run_uuid: str) -> dict[str, str | None]:
    """Best-effort push to the enterprise portal (#241).

    On outage or portal error, queues the run in the outbox with redacted
    error + exponential backoff so the next command/hook can flush it.
    """
    import contextlib

    try:
        try:
            config = cloud.load_cloud_config()
        except cloud.CloudError:
            _, status = cloud.resolve_cloud_status()
            state = "refused" if status.get("key_kind") == "view" else "local_only"
            return {"state": state, "error": None}
        if config is None:
            return {"state": "local_only", "error": None}
        cloud.sync_run(repo, run_uuid, config)
        return {"state": "synced", "error": None}
    except Exception as exc:  # noqa: BLE001 -- any sync failure must not fail the local run
        redacted = cloud.redact_key_text(str(exc))
        with contextlib.suppress(Exception):
            repo.record_sync_failure(run_uuid, redacted)
        logger.debug("cloud sync skipped for run %s (queued): %s", run_uuid, redacted)
        return {"state": "queued", "error": redacted}


def _try_osv_enrich(repo: RunRepository, report_text: str) -> None:
    """Best-effort OSV.dev enrichment right after a successful
    sca-reachability run -- populates the shared cache so the dashboard's
    own (small, capped) top-up pass normally has nothing left to do. A
    `secfoo run` is already dominated by a minutes-long LLM call, so a
    bounded OSV pass here is a rounding error; same failure-tolerance
    contract as _try_cloud_sync, a network hiccup must never fail the
    local run.
    """
    try:
        keys = osv_keys_for_report(report_text)
        if keys:
            osv.enrich_lookups(repo, list(keys))
    except Exception:  # broad on purpose: any enrichment failure must not fail the local run
        logger.debug("OSV enrichment skipped", exc_info=True)


def _stack_fields(stack: Stack | None, language: str | None) -> dict[str, str | None]:
    """language + framework columns for one finding. Framework is the
    comma-joined frameworks detected for that finding's own language, or
    None when unknown (cloud ingest has no workdir to detect from)."""
    frameworks = stack.frameworks_for(language) if stack is not None else []
    return {"language": language, "framework": ",".join(frameworks) or None}


def _closed_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def update_sast_findings(
    repo: RunRepository,
    *,
    project_id: int,
    run_id: int,
    report_text: str,
    workdir: Path | None = None,
    stack: Stack | None = None,
    scan_scope: list[str] | None = None,
    close_stale: bool = True,
) -> None:
    """Matches this run's Findings Register against the project's
    currently-open sast_findings rows by fingerprint (report/sast.py),
    upserting seen-again/new findings and closing whatever was open but
    not seen this run. Unlike _try_cloud_sync/_try_osv_enrich, this is
    pure local DB + CPU work with no network dependency -- its caller logs
    a failure here instead of silently swallowing it (see the call site in
    _run_single_skill), since a silent regression would mean the entire
    Open/Closed Findings feature quietly stops updating without anyone
    noticing.

    Deliberately public (no leading underscore): portal/routes/ingest.py
    calls this too, right after a pushed run is recorded -- the SAST
    dashboard reads only from sast_findings (never re-parsed report text
    at render time, see sast_dashboard.py's module docstring), so without
    this second call site a run pushed via `secfoo cloud sync` would sit
    in the tenant's `runs` table with a real report but never update
    Open/Closed Findings at all.
    """
    findings = findings_with_fingerprints(report_text, workdir=workdir)
    seen_fingerprints = []
    for row in findings:
        # legacy: stored before region hashes; pre-#112: a ranged or
        # multi-site cell whose whole text was taken as the path.
        for old_fp in (row.get("legacy_fingerprint"), row.get("pre_112_fingerprint")):
            if old_fp and old_fp != row["fingerprint"]:
                repo.rekey_open_sast_fingerprint(
                    project_id=project_id,
                    old_fingerprint=old_fp,
                    new_fingerprint=row["fingerprint"],
                )
        vector = row.get("cvss_vector", "").strip()
        score = None
        if vector:
            try:
                score = cvss.base_score(vector)
            except cvss.CvssError:
                # A malformed vector (an off-contract or older report)
                # still gets tracked as a finding -- just without a score,
                # not dropped and not defaulted to a guessed number.
                score = None
        repo.upsert_sast_finding(
            project_id=project_id,
            fingerprint=row["fingerprint"],
            current_ref=row["id"],
            title=row["title"],
            severity=row["severity"],
            cwe=row.get("cwe") or None,
            owasp=row.get("owasp") or None,
            verdict=row.get("verdict") or None,
            location_file=row["location_file"],
            location_line=row.get("location_line"),
            locations=row.get("locations"),
            code_region_hash=row.get("code_region_hash"),
            cvss_vector=vector or None,
            cvss_score=score,
            description=row.get("description") or None,
            recommendation=row.get("recommendation") or None,
            run_id=run_id,
            construct=row.get("construct") or None,
            **_stack_fields(stack, language_for_path(row["location_file"])),
        )
        seen_fingerprints.append(row["fingerprint"])

    # scan_scope (Memory Bank incremental scan): only findings in files this
    # run actually looked at can be closed; everything else stays as it was.
    if close_stale:
        repo.close_stale_sast_findings(
            project_id=project_id,
            run_id=run_id,
            seen_fingerprints=seen_fingerprints,
            closed_at=_closed_now(),
            only_files=scan_scope,
        )


def update_sca_findings(
    repo: RunRepository,
    *,
    project_id: int,
    run_id: int,
    report_text: str,
    stack: Stack | None = None,
    scan_scope: list[str] | None = None,
    close_stale: bool = True,
) -> None:
    """update_sast_findings' lifecycle for the SCA Risk Register."""
    seen_fingerprints = []
    for row in sca_report.findings_with_fingerprints(report_text):
        # legacy: stored with the backticks an agent put around a cell.
        if row["legacy_fingerprint"] != row["fingerprint"]:
            repo.rekey_open_sca_fingerprint(
                project_id=project_id, old_fingerprint=row["legacy_fingerprint"], new_fingerprint=row["fingerprint"]
            )
        repo.upsert_sca_finding(
            project_id=project_id,
            fingerprint=row["fingerprint"],
            run_id=run_id,
            current_ref=row["id"],
            package=row["package"],
            version=row.get("version") or None,
            ecosystem=row.get("ecosystem") or None,
            issue=row.get("issue") or None,
            severity=row["severity"],
            reachability=row.get("reachability") or None,
            fixed_in=row.get("fixed_in") or None,
            cve=row.get("cve") or None,
            reachability_evidence=row.get("reachability_evidence") or None,
            recommendation=row.get("recommendation") or None,
            construct=row.get("construct") or None,
            **_stack_fields(stack, language_for_ecosystem(row.get("ecosystem"))),
        )
        seen_fingerprints.append(row["fingerprint"])
    if close_stale:
        repo.close_stale_findings(
            SCA_SKILL_ID, project_id=project_id, run_id=run_id, seen_fingerprints=seen_fingerprints,
            closed_at=_closed_now(), only_files=scan_scope,
        )


def update_secret_findings(
    repo: RunRepository,
    *,
    project_id: int,
    run_id: int,
    report_text: str,
    workdir: Path | None = None,
    stack: Stack | None = None,
    scan_scope: list[str] | None = None,
    close_stale: bool = True,
) -> None:
    """update_sast_findings' lifecycle for the Secret Scanning register."""
    seen_fingerprints = []
    for row in secret_report.findings_with_fingerprints(report_text, workdir=workdir):
        # legacy: stored without a region hash (e.g. a dot-path before the
        # leading dot was kept); pre-#112: a ranged or multi-site cell.
        for old_fp in (row.get("legacy_fingerprint"), row.get("pre_112_fingerprint")):
            if old_fp and old_fp != row["fingerprint"]:
                repo.rekey_open_secret_fingerprint(
                    project_id=project_id, old_fingerprint=old_fp, new_fingerprint=row["fingerprint"]
                )
        repo.upsert_secret_finding(
            project_id=project_id,
            fingerprint=row["fingerprint"],
            run_id=run_id,
            current_ref=row["id"],
            secret_type=row["secret_type"],
            location_file=row["location_file"],
            location_line=row.get("location_line"),
            locations=row.get("locations"),
            code_region_hash=row.get("code_region_hash"),
            source=row.get("source") or None,
            validity=row.get("validity") or None,
            severity=row["severity"],
            evidence=row.get("evidence"),
            exposure=row.get("exposure") or None,
            remediation=row.get("remediation") or None,
            construct=row.get("construct") or None,
            **_stack_fields(stack, language_for_path(row["location_file"])),
        )
        seen_fingerprints.append(row["fingerprint"])
    if close_stale:
        repo.close_stale_findings(
            SECRET_SKILL_ID, project_id=project_id, run_id=run_id, seen_fingerprints=seen_fingerprints,
            closed_at=_closed_now(), only_files=scan_scope,
        )


def _mark_run_crashed(repo: RunRepository, run_uuid: str, *, duration_seconds: float) -> None:
    """Close out a run whose skill raised before complete_run(): status
    'failed', with the traceback kept as the stderr excerpt. Never raises,
    so it can't mask the original exception."""
    try:
        repo.complete_run(
            run_uuid,
            status="failed",
            exit_code=None,
            duration_seconds=duration_seconds,
            report_path=None,
            prompt_path=None,
            stderr_excerpt=f"secfoo crashed during this run:\n{traceback.format_exc()}"[-STDERR_EXCERPT_LIMIT:],
        )
        _try_cloud_sync(repo, run_uuid)
    except Exception:
        logger.exception("Failed to mark crashed run %s as failed", run_uuid)


STRUCTURED_FINDINGS_SKILLS = frozenset({SAST_SKILL_ID, SCA_SKILL_ID, SECRET_SKILL_ID})
# Memory Bank: skills that may scan only the files changed since the last run. Their findings
# each sit in one file, so an incremental run can tell which ones it re-checked. Everything else
# (threat modeling, SCA, deployment readiness, ...) judges the project as a whole and always
# gets a full scan (SECFOO-80).
INCREMENTAL_SKILLS = frozenset({SAST_SKILL_ID, SECRET_SKILL_ID})


def update_generic_findings(
    repo: RunRepository,
    *,
    skill_id: str,
    project_id: int,
    run_id: int,
    report_text: str,
    close_stale: bool = True,
) -> None:
    """Persist structured findings for a generic OUTPUT_CONTRACT skill (#92)."""
    extraction = extract_generic_report(report_text, skill_id=skill_id)
    if not extraction.contract_valid and not extraction.findings:
        return
    seen_fingerprints: list[str] = []
    for item in extraction.findings:
        fp = item["fingerprint"]
        seen_fingerprints.append(fp)
        repo.upsert_generic_finding(
            project_id=project_id,
            skill_id=skill_id,
            fingerprint=fp,
            run_id=run_id,
            finding_ref=item["id"],
            title=item["title"],
            severity=item["severity"],
            cwe=item["cwe"],
            verdict=item["verdict"],
            body=item["body"],
        )
    if close_stale:
        repo.close_stale_generic_findings(
            skill_id=skill_id,
            project_id=project_id,
            run_id=run_id,
            seen_fingerprints=seen_fingerprints,
        )


# The report section each of the STRUCTURED_FINDINGS_SKILLS lists its findings in. The output contracts
# require it even when there is nothing to report.
_REGISTER_SECTIONS = {
    SAST_SKILL_ID: "Findings Register",
    SCA_SKILL_ID: "Risk Register",
    SECRET_SKILL_ID: "Findings Register",
}


def update_structured_findings(
    repo: RunRepository,
    *,
    skill_id: str,
    project_id: int,
    run_id: int,
    report_text: str,
    workdir: Path | None = None,
    stack: Stack | None = None,
    scan_scope: list[str] | None = None,
    close_stale: bool = True,
) -> None:
    """Dispatches one successful run's report to its skill's findings
    lifecycle (a no-op for skills without one). The single entry point both
    callers use -- _run_single_skill after a local run, and
    portal/routes/ingest.py after a pushed one (no workdir there, so no
    region hashes or framework detection).

    `skill_id` is the OUTPUT type: a custom skill with `output: sast` (#79)
    passes "sast" here, with close_stale=False -- its report covers only
    what that custom review looked at, so it must never close findings
    the built-in scan recorded."""
    register = _REGISTER_SECTIONS.get(skill_id)
    if register and not report_section(report_text, register).strip():
        # A report that never got to its register says nothing about the open
        # findings (update_generic_findings has the same rule).
        close_stale = False
    if skill_id == SAST_SKILL_ID:
        update_sast_findings(
            repo, project_id=project_id, run_id=run_id, report_text=report_text, workdir=workdir, stack=stack,
            scan_scope=scan_scope, close_stale=close_stale,
        )
    elif skill_id == SCA_SKILL_ID:
        update_sca_findings(
            repo, project_id=project_id, run_id=run_id, report_text=report_text, stack=stack, scan_scope=scan_scope,
            close_stale=close_stale,
        )
    elif skill_id == SECRET_SKILL_ID:
        update_secret_findings(
            repo, project_id=project_id, run_id=run_id, report_text=report_text, workdir=workdir, stack=stack,
            scan_scope=scan_scope, close_stale=close_stale,
        )
    elif skill_id not in SPECIALIZED_FINDINGS_OUTPUTS:
        update_generic_findings(
            repo, skill_id=skill_id, project_id=project_id, run_id=run_id,
            report_text=report_text, close_stale=close_stale,
        )


@contextmanager
def _target_workdir(resolved: ResolvedTarget) -> Iterator[Path]:
    if resolved.kind is TargetKind.GITHUB:
        with clone_shallow(resolved.display_name) as tmp_dir:
            yield tmp_dir
    elif resolved.kind in {TargetKind.GITLAB, TargetKind.BITBUCKET}:
        with clone_forge(resolved.display_name, kind=resolved.kind) as tmp_dir:
            yield tmp_dir
    else:
        # A real check, not an assert: asserts are stripped under `python -O`.
        if resolved.path is None:
            raise ValueError(f"local target {resolved.display_name!r} has no path")
        yield resolved.path


_DETAIL_SEV_HEADING_RE = re.compile(
    r"^###\s*\[(?P<severity>[^\]]+)\]\s*(?:(?P<id>[A-Za-z]+\d+)\s*:\s*)?(?P<title>.+?)\s*$"
)
_LOCATION_FIELD_RE = re.compile(r"\*\*Location:\*\*\s*(?P<cell>`?(?P<first>[^`\n:]+)[^\n]*)")
_CODE_SPAN_RE = re.compile(r"`([^`]+)`")
_BACKTICKED_SITE_RE = re.compile(r"\s*`[^`]+(?::|#L)\d[^`]*`")


def _normalize_sev_word(value: str | None) -> str:
    v = (value or "").strip().strip("*").strip().lower()
    return "info" if v == "informational" else v


def _site_text(location: str) -> str:
    """The part of a location that names its sites.

    Prose may follow backticked sites, so only the backticked parts count then. In
    "app/a.py:4 (`login`)" the backticks hold no site, so the whole text counts.
    """
    if _BACKTICKED_SITE_RE.match(location):
        return ", ".join(_CODE_SPAN_RE.findall(location))
    return location


def _finding_paths(
    first: str, location: str, *, workdir: Path | None, changed_files: list[str] | None
) -> list[str]:
    """Every path in a finding's location, so a change to any of its files is seen.

    Without a readable first path there is no location, and the finding stays in scope.
    """
    if not normalize_scope_path(first):
        return []
    # The cell may hold more than paths ("app/a.py:4 (login)", "app/a.py#L4", a link,
    # a full path), which parse_locations keeps, so look for the changed paths too.
    text = _site_text(location).replace("\\", "/")
    if workdir is not None:
        text = text.replace(f"{workdir.as_posix()}/", "")
    named = [
        path for path in changed_files or []
        if path in text and re.search(rf"(?<![\w./-])(?:\./|/)?{re.escape(path)}(?![\w/-]|\.\w)", text)
    ]
    return [first, *(site.path for site in parse_locations(location)), *named]


def _extract_run_findings(
    *,
    output_type: str,
    skill_id: str,
    report_text: str,
    workdir: Path | None,
    changed_files: list[str] | None,
) -> list[dict[str, str]]:
    """Extract per-finding identity + diff scope for `--baseline` and `--fail-scope` (#109).

    The severity counts, and so a plain `--fail-on`, come from the finding
    headings. A finding whose register row is missing, unreadable or has a
    severity cell like `**High**` must not pass the gate only because one of
    these options is set, so the heading decides here too.
    """
    scope_by_id = extract_scope_by_id(report_text)
    severity_by_id: dict[str, str] = {}
    for heading, _body in detail_blocks(report_text):
        m = _DETAIL_SEV_HEADING_RE.match(heading)
        if m and m.group("id"):
            severity_by_id.setdefault(m.group("id"), m.group("severity"))
    row_ids: set[str] = set()
    extracted: list[dict[str, str]] = []
    if output_type == SAST_SKILL_ID:
        for row in findings_with_fingerprints(report_text, workdir=workdir):
            paths = _finding_paths(
                row["location_file"], row["location"], workdir=workdir, changed_files=changed_files
            )
            scope = classify_finding_scope(paths, changed_files, explicit_scope=scope_by_id.get(row["id"]))
            extracted.append(
                {
                    "fingerprint": row["fingerprint"],
                    "skill_id": skill_id,
                    "severity": _normalize_sev_word(severity_by_id.get(row["id"]) or row.get("severity")),
                    "title": row.get("title") or row["id"],
                    "scope": scope,
                }
            )
            row_ids.add(row["id"])
    elif output_type == SECRET_SKILL_ID:
        for row in secret_report.findings_with_fingerprints(report_text, workdir=workdir):
            paths = _finding_paths(
                row["location_file"], row["location"], workdir=workdir, changed_files=changed_files
            )
            scope = classify_finding_scope(paths, changed_files, explicit_scope=scope_by_id.get(row["id"]))
            extracted.append(
                {
                    "fingerprint": row["fingerprint"],
                    "skill_id": skill_id,
                    "severity": _normalize_sev_word(severity_by_id.get(row["id"]) or row.get("severity")),
                    "title": row.get("secret_type") or row["id"],
                    "scope": scope,
                }
            )
            row_ids.add(row["id"])
    elif output_type == SCA_SKILL_ID:
        for row in sca_report.findings_with_fingerprints(report_text):
            scope = classify_finding_scope([], changed_files, explicit_scope=scope_by_id.get(row["id"]))
            extracted.append(
                {
                    "fingerprint": row["fingerprint"],
                    "skill_id": skill_id,
                    "severity": _normalize_sev_word(severity_by_id.get(row["id"]) or row.get("severity")),
                    "title": f"{row.get('package')}@{row.get('version') or '?'}: {row.get('issue') or ''}".strip(),
                    "scope": scope,
                }
            )
            row_ids.add(row["id"])

    for heading, body in detail_blocks(report_text):
        m = _DETAIL_SEV_HEADING_RE.match(heading)
        if not m:
            continue
        loc_m = _LOCATION_FIELD_RE.search(body)
        paths = []
        if loc_m:
            cell = " ".join(loc_m.group("cell").split())
            paths = _finding_paths(
                loc_m.group("first").strip(),
                _site_text(cell),
                workdir=workdir,
                changed_files=changed_files,
            )
        fid = (m.group("id") or "").strip()
        # A heading without an id may repeat a row, so it counts only when
        # the report has no rows.
        if row_ids and (not fid or fid in row_ids):
            continue
        explicit = extract_scope_from_block(body) or (scope_by_id.get(fid) if fid else None)
        scope = classify_finding_scope(paths, changed_files, explicit_scope=explicit)
        extracted.append(
            {
                "fingerprint": "",
                "skill_id": skill_id,
                "severity": _normalize_sev_word(m.group("severity")),
                "title": m.group("title").strip(),
                "scope": scope,
            }
        )
    return extracted


def _run_single_skill(
    *,
    skill_id: str,
    project_id: int,
    agent_id: str,
    target_ctx: TargetContext,
    confluence_urls: list[str],
    depth: Literal["quick", "standard"],
    timeout: int | None,
    db_path,
    on_skill_start: Callable[[str], None] | None,
    on_skill_complete: Callable[[str, str], None] | None,
    assessment_id: int | None = None,
    exclude_paths: list[str] | None = None,
    changed_files: list[str] | None = None,
    stack: Stack | None = None,
    model: str | None = None,
    max_input_tokens: int | None = None,
    trigger: dict[str, object] | None = None,
) -> RunOutcome:
    skill = load_skill(skill_id)
    memory_enabled = memory.is_active_for_agent(agent_id)
    prompt = render_prompt(
        skill,
        target_ctx,
        depth=depth,
        exclude_paths=exclude_paths,
        changed_files=changed_files,
        memory_enabled=memory_enabled,
        stack=stack,
    )

    # A fresh connection per worker thread: sqlite3 connections may not be
    # shared across threads.
    repo = RunRepository(db_path=db_path)
    try:
        run_uuid = repo.create_run(
            project_id=project_id,
            skill_id=skill.id,
            skill_name=skill.name,
            agent_id=agent_id,
            confluence_urls=confluence_urls,
            assessment_id=assessment_id,
            model=model,
            skill_version=skill.version,
            skill_source=skill.source_label,
            skill_sha256=skill.sha256 or None,
            trigger=trigger,
        )
        started = time.monotonic()

        # The row now says 'running' and only complete_run() moves it on, so
        # anything raised before that point (adapter crash, disk error, a
        # report parser) must still close the row out -- otherwise it reads
        # as "running" in `secfoo list` and the dashboard forever.
        try:
            report_dir = run_dir(run_uuid)
            report_dir.mkdir(parents=True, exist_ok=True)
            prompt_path = report_dir / "prompt.md"
            prompt_path.write_text(prompt, encoding="utf-8")

            if on_skill_start:
                on_skill_start(skill.name)

            adapter = get_adapter(agent_id)
            if model is not None:
                adapter.configure_model(model)
            if max_input_tokens is not None:
                adapter.configure_max_input_tokens(max_input_tokens)
            # Memory Bank: look up the last successful commit so the adapter can diff and send only
            # changed files -- only for skills whose findings are tied to files; the rest need the
            # whole project every time (SECFOO-80).
            prev_commit = (
                repo.get_last_commit(project_id=project_id, skill_id=skill.id)
                if skill.output_type in INCREMENTAL_SKILLS
                else None
            )
            # Memory Bank: this run's baseline for future diffs -- HEAD, but only if the tree is clean.
            # A scan of uncommitted edits isn't a scan of HEAD; using HEAD as its baseline would hide
            # those edits being undone later (SECFOO-80). Checked before the agent runs, since some
            # agents write files into the target.
            target_commit = _git_head_commit(target_ctx.local_path)
            if target_commit is not None and _git_tree_dirty(target_ctx.local_path):
                target_commit = None
            run_kwargs: dict[str, object] = {"prev_commit": prev_commit}
            if getattr(adapter, "collects_files", False):
                # The api agent builds the model's input itself, so it must drop
                # these files; CLI agents are told about them in the prompt (SECFOO-81).
                run_kwargs["exclude_paths"] = exclude_paths
            result = adapter.run(prompt, workdir=target_ctx.local_path, timeout=timeout, **run_kwargs)

            (report_dir / "stdout.log").write_text(result.stdout, encoding="utf-8")
            (report_dir / "stderr.log").write_text(result.stderr, encoding="utf-8")
            report_path = report_dir / "report.md"
            report_text = strip_preamble(result.raw_report)
            report_path.write_text(report_text, encoding="utf-8")
            failure_reason = None
            try:
                report_text = parse_report(report_text)
                severity = count_severities(report_text)
            except MalformedReportError as error:
                failure_reason = f"malformed report: {error}"
                result.status = "failed"
                result.exit_code = 1
                result.stderr = (result.stderr + "\n" if result.stderr else "") + failure_reason
                (report_dir / "stderr.log").write_text(result.stderr, encoding="utf-8")
                severity = SeverityCounts()
            if on_skill_complete:
                on_skill_complete(skill.name, result.status)

            effective_scan_scope = changed_files if changed_files is not None else result.scan_scope
            # #131: a Responsible AI report has its own contract. Parse it
            # at completion (not on every dashboard request) and persist the
            # profile, dimension coverage and per-finding tags in one
            # transaction with the run row. A custom skill reusing the RAI
            # output type gets the same treatment.
            overall_rating = None
            rai_dimensions = None
            rai_findings = None
            if result.status == "success" and skill.output_type == RESPONSIBLE_AI_SKILL_ID:
                try:
                    rai_report = parse_responsible_ai_report(report_text)
                    overall_rating = rai_report.overall_rating
                    rai_dimensions = [
                        {
                            "dimension": row.dimension,
                            "status": row.status,
                            "evidence": row.evidence,
                            "finding_ids": list(row.finding_ids),
                            "stakes_tier": rai_report.profile.stakes_tier,
                            "profile": rai_report.profile.as_dict(),
                        }
                        for row in rai_report.dimensions
                    ]
                    rai_findings = [
                        {
                            "finding_ref": row.finding_id,
                            "title": row.title,
                            "severity": row.severity,
                            "dimension": row.dimension,
                            "framework": row.framework,
                            "stakes": row.stakes,
                            "description": row.description,
                            "recommendation": row.recommendation,
                        }
                        for row in rai_report.findings
                    ]
                except Exception:
                    logger.exception("Failed to parse Responsible AI report for run %s", run_uuid)

            repo.complete_run(
                run_uuid,
                status=result.status,
                exit_code=result.exit_code,
                duration_seconds=result.duration_seconds,
                report_path=str(report_path),
                prompt_path=str(prompt_path),
                stderr_excerpt=(result.stderr or "")[:STDERR_EXCERPT_LIMIT] or None,
                critical_count=severity.critical,
                high_count=severity.high,
                medium_count=severity.medium,
                low_count=severity.low,
                info_count=severity.info,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                cost_usd=result.cost_usd,
                target_commit=target_commit,  # Memory Bank: persisted for incremental diff rescans.
                memory_enabled=memory_enabled,
                scan_scope=effective_scan_scope,
                overall_rating=overall_rating,
                rai_dimensions=rai_dimensions,
                rai_findings=rai_findings,
            )
        except BaseException:
            # BaseException so Ctrl+C mid-run is recorded too; re-raised
            # either way, so callers see exactly what they did before.
            _mark_run_crashed(repo, run_uuid, duration_seconds=time.monotonic() - started)
            raise

        context_records: tuple[CoverageRecord, ...] = ()
        if target_ctx.context_brief is not None:
            try:
                records = coverage_for_run(
                    target_ctx.context_brief, report_text, run_succeeded=result.status == "success",
                )
                repo.replace_context_sources(run_uuid, [(r.source, r.type, r.reached, r.notes) for r in records])
                context_records = tuple(records)
            except Exception:
                logger.exception("Failed to record documentation coverage for run %s", run_uuid)

        run_findings: list[dict[str, str]] = []
        if result.status == "success":
            output_type = skill.output_type  # #79: a custom skill may reuse a built-in's lifecycle
            if output_type == SCA_SKILL_ID:
                _try_osv_enrich(repo, report_text)
            if output_type in STRUCTURED_FINDINGS_SKILLS:
                try:
                    completed_run = repo.get_run(run_uuid)
                    update_structured_findings(
                        repo,
                        skill_id=output_type,
                        project_id=project_id,
                        run_id=completed_run.id,
                        report_text=report_text,
                        workdir=target_ctx.local_path,
                        stack=stack,
                        scan_scope=effective_scan_scope,
                        close_stale=skill.is_builtin,
                    )
                except Exception:
                    logger.exception("Failed to update %s finding lifecycle for run %s", skill.id, run_uuid)
            if output_type in INCREMENTAL_SKILLS and result.scan_scope is not None and changed_files is None:
                # Memory Bank: an incremental report only covers the changed files, so its counts
                # would read "0 findings" while findings in unchanged files are still open -- and
                # --fail-on would pass (SECFOO-80). Count what's open across the project instead,
                # as a full scan would. A --changed-since / --changed-files run keeps its own
                # counts: there, gating on the changed files only is the point.
                try:
                    open_counts = repo.open_finding_severity_counts(output_type, project_id=project_id)
                    repo.set_run_severity_counts(run_uuid, open_counts)
                    severity = SeverityCounts(**open_counts)
                except Exception:
                    logger.exception("Failed to recount open findings for incremental run %s", run_uuid)
            if skill.id not in SPECIALIZED_FINDINGS_OUTPUTS:
                try:
                    completed_run = repo.get_run(run_uuid)
                    update_generic_findings(
                        repo,
                        skill_id=skill.id,
                        project_id=project_id,
                        run_id=completed_run.id,
                        report_text=report_text,
                        # A scoped run (--changed-since/--changed-files, or an
                        # adapter that only sent changed files) did not look at
                        # the rest of the repo, so it must not close findings
                        # it never re-checked. Generic findings carry no file
                        # location to classify against the scope.
                        close_stale=effective_scan_scope is None,
                    )
                except Exception:
                    logger.exception("Failed to update generic finding lifecycle for run %s", run_uuid)
            run_findings = _extract_run_findings(
                output_type=output_type,
                skill_id=skill.id,
                report_text=report_text,
                workdir=target_ctx.local_path,
                changed_files=changed_files,
            )

        # After the lifecycle update, so the portal gets an incremental run's corrected counts.
        _try_cloud_sync(repo, run_uuid)
        return RunOutcome(
            run_uuid=run_uuid,
            skill_id=skill.id,
            skill_name=skill.name,
            agent_id=agent_id,
            status=result.status,
            exit_code=result.exit_code,
            duration_seconds=result.duration_seconds,
            report_path=str(report_path),
            model=model,
            cost_usd=result.cost_usd,
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
            critical_count=severity.critical,
            high_count=severity.high,
            medium_count=severity.medium,
            low_count=severity.low,
            info_count=severity.info,
            failure_reason=failure_reason,
            context_sources=context_records,
            project_id=project_id,
            findings=tuple(run_findings),
            changed_files=tuple(changed_files) if changed_files is not None else None,
        )
    finally:
        repo.close()


def execute_runs(
    *,
    skill_ids: list[str],
    target: str | None,
    confluence_urls: list[str],
    context_sources: list[ContextSource] | None = None,
    mcp_servers: list[MCPServerConfig] | None = None,
    agent_id: str,
    model: str | None = None,
    models_by_skill: dict[str, str | None] | None = None,
    max_input_tokens: int | None = None,
    depth: Literal["quick", "standard"] = "quick",
    timeout: int | None = None,
    repo: RunRepository | None = None,
    on_skill_start: Callable[[str], None] | None = None,
    on_skill_complete: Callable[[str, str], None] | None = None,
    assessment_id: int | None = None,
    exclude_paths: list[str] | None = None,
    changed_since: str | None = None,
    changed_files: list[str] | None = None,
    project_id: int | None = None,
    project_display_name: str | None = None,
    assessment_application_id: str | None = None,
    trigger: dict[str, object] | None = None,
) -> list[RunOutcome]:
    """Run each skill in `skill_ids` concurrently against `agent_id`.

    `on_skill_start(skill_name)` fires right before an agent CLI is invoked
    for a skill, and `on_skill_complete(skill_name, status)` fires right
    after -- callers (e.g. the CLI) use these to show live progress, since
    an individual agent invocation can take minutes with no output of its
    own. Both may be called concurrently from different threads.

    `context_sources` and `mcp_servers` feed the prompt's documentation brief:
    URLs are classified with likely MCP readers named, and local files or
    folders are extracted and inlined by secfoo.

    `project_id`, when given, attaches every run to that EXISTING project
    instead of the one `resolve_target(target)` would normally
    create/reuse from `target` itself -- `target` still supplies the
    actual files-to-scan directory (resolved and read exactly as usual),
    it just isn't treated as this project's identity. Used by the
    Third-Party Risk Assessment auto-trigger (web/routes/assessments.py),
    whose "target" is a synthetic temp directory of extracted vendor
    document text, not the vendor's real project.

    `assessment_id`, when left as None, is not simply "no assessment" --
    a fresh internal assessment case file is created for the resolved
    project and every skill in `skill_ids` attaches to it. This is what
    makes an ad-hoc `secfoo run` (no `--assessment` flag) show up as a
    real case file (and, for skills like responsible-ai-compliance,
    actually appear on their dashboard) instead of silently existing only
    as a standalone run. Callers that already manage their own assessment
    lifecycle (e.g. the Third-Party Risk Assessment auto-trigger above)
    pass `assessment_id` explicitly and skip this.

    `project_display_name` and `assessment_application_id` feed that same
    auto-creation: a caller (the CLI, interactively) can supply a
    human-chosen project name and application ID instead of leaving the
    project stuck with its auto-derived name and the assessment with no
    application ID -- both of which make a case file much harder to find
    again later. Ignored when `project_id` or `assessment_id` is given
    explicitly, since those name an already-identified project/assessment.

    Auto-creation also consolidates by `assessment_application_id`: if an
    assessment for this project already carries that same application ID
    (from an earlier `secfoo run` against the same target with the same
    --app-id), the new run attaches to THAT assessment instead of minting
    a fresh one every time -- otherwise every rescan of the same system
    would fragment into its own separate, mostly-empty case file.
    """
    ensure_store_dirs()
    owns_repo = repo is None
    repo = repo or RunRepository()
    cloud.flush_outbox(repo)
    effective_trigger = trigger if trigger is not None else {"source": "cli", "event": "manual"}
    try:
        resolved = resolve_target(target)
        if project_id is None:
            project_id = repo.upsert_project(
                identifier=resolved.display_name,
                display_name=_project_display_name(resolved),
                kind=resolved.kind.value,
            )
            if project_display_name:
                repo.rename_project(project_id, project_display_name)
        if assessment_id is None:
            existing_assessment = None
            if assessment_application_id:
                existing_assessment = repo.find_assessment_by_application_id(
                    project_id=project_id, application_id=assessment_application_id
                )
            if existing_assessment is not None:
                assessment_id = existing_assessment.id
            else:
                assessment_id = repo.create_assessment(
                    project_id=project_id,
                    assessment_type="internal",
                    status="in_progress",
                    application_id=assessment_application_id,
                )
        db_path = repo.db_path

        context_brief = build_context_brief(context_sources, mcp_servers) if context_sources else None
        # #131: load an attached AI-BOM once as reference data (not
        # instructions). The renderer includes it only in prompts for the
        # Responsible AI output type, so other skills are unaffected.
        ai_bom_section = ai_bom_brief_section(
            repo.list_ai_bom_items(assessment_id) if assessment_id is not None else []
        )
        with _target_workdir(resolved) as workdir:
            scoped_files: list[str] | None = None
            if changed_since is not None:
                scoped_files = resolve_changed_since(workdir, changed_since)
            elif changed_files is not None:
                scoped_files = [normalize_scope_path(p) for p in changed_files if normalize_scope_path(p)]

            target_ctx = TargetContext(
                kind=resolved.kind.value,  # type: ignore[arg-type]
                local_path=workdir,
                display_source=resolved.display_name,
                confluence_urls=confluence_urls,
                context_brief=context_brief,
                ai_bom_section=ai_bom_section,
            )
            # Once per target, not per skill: every skill scans the same tree.
            stack = detect_stack(workdir)
            with ThreadPoolExecutor(max_workers=max(1, len(skill_ids))) as pool:
                futures = [
                    pool.submit(
                        _run_single_skill,
                        skill_id=skill_id,
                        project_id=project_id,
                        agent_id=agent_id,
                        model=(models_by_skill[skill_id] if models_by_skill and skill_id in models_by_skill else model),
                        max_input_tokens=max_input_tokens,
                        target_ctx=target_ctx,
                        confluence_urls=confluence_urls,
                        depth=depth,
                        timeout=timeout,
                        db_path=db_path,
                        on_skill_start=on_skill_start,
                        on_skill_complete=on_skill_complete,
                        assessment_id=assessment_id,
                        exclude_paths=exclude_paths,
                        changed_files=scoped_files,
                        stack=stack,
                        trigger=effective_trigger,
                    )
                    for skill_id in skill_ids
                ]
                # Iterating futures in submission order still reflects real
                # concurrency (each already runs in the pool); this just
                # keeps the returned list in the order skills were requested.
                outcomes = [f.result() for f in futures]
        return outcomes
    finally:
        if owns_repo:
            repo.close()
