from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class ProjectRecord:
    id: int
    identifier: str
    display_name: str
    kind: str
    first_seen_at: str
    last_run_at: str


@dataclass(frozen=True)
class RunRecord:
    id: int
    run_uuid: str
    project_id: int
    skill_id: str
    skill_name: str
    agent_id: str
    confluence_urls: list[str]
    status: str
    exit_code: int | None
    started_at: str
    finished_at: str | None
    duration_seconds: float | None
    report_path: str | None
    prompt_path: str | None
    stderr_excerpt: str | None
    assessment_id: int | None = None
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    cloud_synced_at: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    project_display_name: str | None = None
    model: str | None = None
    target_commit: str | None = None  # Memory Bank: git HEAD SHA at scan time.
    memory_enabled: int | None = None  # 1/0: secfoo-memory tools wired in; NULL = unknown (older run).
    # Memory Bank: paths an incremental scan covered; None = full scan.
    scan_scope: list[str] | None = None
    # #79: the skill definition that produced this run (NULL on older runs).
    skill_version: int | None = None
    skill_source: str | None = None
    skill_sha256: str | None = None
    # #131: the report's own overall rating, stored at run completion.
    overall_rating: str | None = None
    # #241: trigger provenance + outbox retry metadata
    trigger: dict[str, object] | None = None
    sync_attempts: int = 0
    last_sync_error: str | None = None
    next_sync_at: str | None = None


@dataclass(frozen=True)
class ContextSourceRecord:
    id: int
    run_id: int
    position: int
    source: str
    type: str
    reached: bool
    notes: str


@dataclass(frozen=True)
class AssessmentRecord:
    id: int
    project_id: int
    assessment_type: str
    status: str
    application_id: str | None
    sar_number: str | None
    reviewer: str | None
    review_date: str | None
    notes: str | None
    created_at: str
    updated_at: str
    assessment_uuid: str | None = None
    project_display_name: str | None = None
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    # Derived, not stored: see RunRepository._responsible_ai_badges.
    responsible_ai_risk: str | None = None
    responsible_ai_status: str | None = None


@dataclass(frozen=True)
class AttachmentRecord:
    id: int
    assessment_id: int
    file_path: str
    original_name: str
    attachment_kind: str
    uploaded_at: str


@dataclass(frozen=True)
class ExceptionRecord:
    id: int
    project_id: int
    assessment_id: int | None
    title: str
    standard_or_control: str | None
    justification: str
    granted_by: str
    status: str
    created_at: str
    updated_at: str
    expires_at: str
    project_display_name: str | None = None


@dataclass(frozen=True)
class PostBuildFindingRecord:
    id: int
    project_id: int
    run_id: int | None
    title: str
    description: str | None
    discovered_by: str | None
    discovered_at: str
    created_at: str
    project_display_name: str | None = None


@dataclass(frozen=True)
class ThreatAcceptanceRecord:
    id: int
    project_id: int
    run_id: int | None
    threat_ref: str
    title: str
    justification: str
    accepted_by: str
    status: str
    expires_at: str | None
    created_at: str
    updated_at: str
    project_display_name: str | None = None


@dataclass(frozen=True)
class OsvLookupRecord:
    ecosystem: str
    package: str
    version: str
    vulns: list[dict]
    queried_at: str


@dataclass(frozen=True)
class SastFindingRecord:
    id: int
    project_id: int
    fingerprint: str
    current_ref: str
    title: str
    severity: str
    cwe: str | None
    owasp: str | None
    verdict: str | None
    location_file: str
    location_line: str | None
    cvss_vector: str | None
    cvss_score: float | None
    code_region_hash: str | None
    status: str
    first_seen_run_id: int
    first_seen_at: str
    last_seen_run_id: int
    last_seen_at: str
    closed_in_run_id: int | None
    closed_at: str | None
    description: str | None = None
    recommendation: str | None = None
    language: str | None = None
    framework: str | None = None
    construct: str | None = None
    review_status: str | None = None
    review_note: str | None = None
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    locations: str | None = None
    project_display_name: str | None = None

    def sites(self) -> list[dict]:
        """Every site of this finding (#112): the `locations` JSON, or the
        single location_file/location_line for a row that has none."""
        return _sites(self.locations, self.location_file, self.location_line)


@dataclass(frozen=True)
class ScaFindingRecord:
    id: int
    project_id: int
    fingerprint: str
    current_ref: str
    package: str
    version: str | None
    ecosystem: str | None
    issue: str | None
    severity: str
    reachability: str | None
    fixed_in: str | None
    cve: str | None
    reachability_evidence: str | None
    recommendation: str | None
    language: str | None
    framework: str | None
    construct: str | None
    status: str
    first_seen_run_id: int
    first_seen_at: str
    last_seen_run_id: int
    last_seen_at: str
    closed_in_run_id: int | None
    closed_at: str | None
    project_display_name: str | None = None


@dataclass(frozen=True)
class SecretFindingRecord:
    id: int
    project_id: int
    fingerprint: str
    current_ref: str
    secret_type: str
    location_file: str
    location_line: str | None
    code_region_hash: str | None
    source: str | None
    validity: str | None
    severity: str
    evidence: str | None
    exposure: str | None
    remediation: str | None
    language: str | None
    framework: str | None
    construct: str | None
    status: str
    first_seen_run_id: int
    first_seen_at: str
    last_seen_run_id: int
    last_seen_at: str
    closed_in_run_id: int | None
    closed_at: str | None
    locations: str | None = None
    project_display_name: str | None = None


@dataclass(frozen=True)
class GenericFindingRecord:
    id: int
    project_id: int
    skill_id: str
    fingerprint: str
    finding_ref: str
    title: str
    severity: str
    cwe: str
    verdict: str
    body: str
    status: str
    first_seen_run_id: int
    first_seen_at: str
    last_seen_run_id: int
    last_seen_at: str
    closed_in_run_id: int | None
    closed_at: str | None
    project_display_name: str | None = None


@dataclass(frozen=True)
class CostRow:
    label: str
    runs: int
    # None means every run in this group is unpriced (no agent in it reports
    # the figure), not that the group used zero -- SECFOO-34.
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None
    unpriced_runs: int
    is_other: bool = False


def _sites(locations: str | None, location_file: str, location_line: str | None) -> list[dict]:
    try:
        sites = json.loads(locations) if locations else []
    except ValueError:
        sites = []
    if not isinstance(sites, list) or not sites:
        return [{"path": location_file, "start_line": location_line, "end_line": None}]
    return [site for site in sites if isinstance(site, dict) and site.get("path")]
