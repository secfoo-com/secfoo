from __future__ import annotations

import difflib
import json
import os
import platform
import shutil
import sys
from dataclasses import asdict
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table

from secfoo import cloud as cloud_module
from secfoo import mcp as mcp_module
from secfoo import memory as memory_module
from secfoo.__about__ import __version__
from secfoo.agents.models import discover_models, validate_model_selection
from secfoo.agents.registry import ADAPTERS, get_adapter
from secfoo.aibom import AIBOMParseError, parse_ai_bom
from secfoo.attachments import infer_attachment_kind
from secfoo.cloud import CloudConfig, CloudError
from secfoo.config import CLOUD_CONFIG_PATH, STORE_DIR, attachment_dir
from secfoo.context_run import resolve_run_context
from secfoo.context_sources import ContextSourceError
from secfoo.cost import format_cost, format_tokens, sum_optional
from secfoo.profile import (
    PROFILE_DIR,
    ProfileError,
    build_profile,
    check_overwrite,
    check_profile,
    load_profile,
    write_profile,
)
from secfoo.report.baseline import (
    BaselineError,
    check_baseline,
    load_baseline,
    write_baseline,
)
from secfoo.report.gitlab import REPORT_TYPES as GITLAB_REPORT_TYPES
from secfoo.report.gitlab import findings_to_gitlab
from secfoo.report.jsonl import findings_to_jsonl
from secfoo.report.sarif import findings_to_sarif
from secfoo.rules import (
    DEFAULT_MAX_BYTES,
    MIN_MAX_BYTES,
    TARGETS,
    apply_changes,
    plan_rules,
)
from secfoo.runner import _project_display_name, already_scanned_skills, execute_runs
from secfoo.settings import (
    CONFIG_PATH,
    ConfigError,
    get_config_value,
    load_config,
    resolve_model,
    set_config_value,
)
from secfoo.skills.loader import (
    SkillLoadError,
    load_all_skills,
    load_skill,
    register_skill_file,
)
from secfoo.skills.renderer import merge_excludes as _merge_excludes
from secfoo.storage.repository import RunRepository
from secfoo.targets.diff import ChangedScopeError, load_changed_files
from secfoo.targets.resolver import TargetResolutionError, resolve_target

app = typer.Typer(name="secfoo", help="Open-source cybersecurity digital worker: an AI security engineer for design review, threat modeling, SAST, SCA and secret scanning.")
mcp_app = typer.Typer(name="mcp", help="Manage MCP servers configured in ~/.secfoo/config.toml.")
config_app = typer.Typer(name="config", help="Manage ~/.secfoo/config.toml.")
assessment_app = typer.Typer(name="assessment", help="Manage assessment case files.")
exception_app = typer.Typer(name="exception", help="Manage risk-acceptance exceptions.")
miss_app = typer.Typer(name="miss", help="Record threats a threat model missed, found post-build.")
accept_app = typer.Typer(name="accept", help="Record a human risk acceptance for a specific threat.")
cloud_app = typer.Typer(name="cloud", help="Connect to the secfoo enterprise portal.")
vendor_app = typer.Typer(name="vendor", help="Fetch optional local assets for the dashboard.")
memory_app = typer.Typer(name="memory", help="Connect to secfoo-memory, the vulnerability pattern service.")
findings_app = typer.Typer(name="findings", help="Query the structured findings recorded by past runs.")
baseline_app = typer.Typer(name="baseline", help="Manage accepted findings baselines for CI gates and exports.")
app.add_typer(mcp_app, name="mcp")
app.add_typer(memory_app, name="memory")
findings_app.add_typer(baseline_app, name="baseline")
app.add_typer(findings_app, name="findings")
runtime_app = typer.Typer(name="runtime", help="Runtime evidence for SCA findings (opt-in; see docs/REFERENCE.md).")
app.add_typer(runtime_app, name="runtime")
app.add_typer(config_app, name="config")
app.add_typer(assessment_app, name="assessment")
app.add_typer(exception_app, name="exception")
app.add_typer(miss_app, name="miss")
app.add_typer(accept_app, name="accept")
profile_app = typer.Typer(name="profile", help="Build one file with the security context Secfoo has for a project.")
app.add_typer(profile_app, name="profile")
rules_app = typer.Typer(name="rules", help="Write the security profile into coding agents' instruction files.")
app.add_typer(rules_app, name="rules")
app.add_typer(cloud_app, name="cloud")
app.add_typer(vendor_app, name="vendor")
skills_app = typer.Typer(name="skills", help="List, create, validate and preview skills, including your own.")
app.add_typer(skills_app, name="skills")
console = Console()
err_console = Console(stderr=True)

CONFIG_EXAMPLE_PATH = Path(__file__).parent / "config.example.toml"


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"secfoo {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", is_eager=True, callback=_show_version, help="Show the installed version and exit."),
    ] = False,
) -> None:
    """Open-source cybersecurity digital worker: an AI security engineer for design review, threat modeling, SAST, SCA and secret scanning."""


@app.command()
def version(
    json_output: Annotated[bool, typer.Option("--json", help="Print the details as JSON.")] = False,
) -> None:
    """Print the secfoo version, Python runtime and store paths."""
    details = {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "store_path": str(STORE_DIR),
        "config_path": str(CONFIG_PATH),
    }
    if json_output:
        typer.echo(json.dumps(details))
        return
    for key, value in details.items():
        console.print(f"[bold]{key}[/]: {value}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_date(value: str | None) -> str | None:
    """Typer callback for the `--expires-at` / `--discovered-at` style
    options that are documented as YYYY-MM-DD: rejects anything that
    doesn't parse as that shape at input time.

    Without this, an unparseable value (a typo, a different format) was
    accepted and stored as-is, then silently ignored by every downstream
    consumer that parses it with `datetime.fromisoformat` (the aging
    buckets in storage/repository.py, the past-due check in
    web/top_findings.py) -- the exception/finding looked normal in
    `list`/`show` but its expiry could never be tracked, detected as
    past-due, or surfaced on the dashboard.
    """
    if value is None:
        return None
    try:
        date.fromisoformat(value)
    except ValueError:
        raise typer.BadParameter(f"'{value}' is not a valid date -- expected YYYY-MM-DD.") from None
    return value


# Derived from the skill definition files rather than hand-listed, so
# dropping a new definitions/*.md in registers it with the CLI (and its
# --help choices) automatically. Hand-maintaining this enum alongside the
# files is exactly the kind of drift that ships a skill the web UI offers
# but the CLI rejects.
SkillId = Enum(  # type: ignore[misc]
    "SkillId",
    {skill.id.upper().replace("-", "_"): skill.id for skill in load_all_skills().values()},
    type=str,
)


class AgentId(str, Enum):
    CLAUDE = "claude"
    CURSOR = "agent"
    ANTIGRAVITY = "agy"
    GEMINI = "gemini"
    COPILOT = "copilot"
    API = "api"
    CODEX = "codex"
    DROID = "droid"
    DEVIN = "devin"
    OPENCODE = "opencode"


class DepthId(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"


class FailOn(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Exit codes for `secfoo run`, so CI can tell "the scan broke" from "the
# scan worked and the policy gate failed" without parsing output.
EXIT_RUN_FAILED = 1
EXIT_GATE_FAILED = 2
EXIT_COST_EXCEEDED = 3

_SEVERITY_ORDER = ("critical", "high", "medium", "low")


class FailScope(str, Enum):
    ALL = "all"
    CHANGED = "changed"


def _findings_at_or_above(
    outcome,
    threshold: str,
    *,
    fail_scope: str = "all",
    baselined_fingerprints: set[str] | None = None,
) -> tuple[int, int]:
    """Return `(counted, excluded_by_baseline)` for findings at `threshold` or worse."""
    levels = _SEVERITY_ORDER[: _SEVERITY_ORDER.index(threshold) + 1]
    run_findings = getattr(outcome, "findings", ()) or ()
    if run_findings and (fail_scope != "all" or baselined_fingerprints is not None):
        counted = 0
        excluded = 0
        for item in run_findings:
            if item.get("severity") not in levels:
                continue
            if fail_scope == "changed" and item.get("scope") == "context":
                continue
            fp = item.get("fingerprint") or ""
            if baselined_fingerprints and fp and fp in baselined_fingerprints:
                excluded += 1
                continue
            counted += 1
        return counted, excluded
    total = sum(getattr(outcome, f"{level}_count", 0) for level in levels)
    return total, 0


class AssessmentTypeId(str, Enum):
    INTERNAL = "internal"
    THIRD_PARTY = "third-party"


class AssessmentStatusId(str, Enum):
    READY = "ready"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    BLOCKED = "blocked"


def _db_assessment_type(value: AssessmentTypeId) -> str:
    return value.value.replace("-", "_")


def _is_interactive() -> bool:
    """False under CI/scripted use (and test runners) -- gates the
    project-name/application-id prompts in `run` so headless invocations
    never block on stdin. A separate function (rather than an inline
    `sys.stdin.isatty()`) so tests can force each branch: real terminals
    replace stdin with something click's CliRunner controls, which the
    test process can't reliably make isatty() report True for.
    """
    return sys.stdin.isatty()


def _confirm_untrusted_skills(skill_ids: list[str], *, yes: bool, json_output: bool) -> None:
    """#93: a skill's text becomes agent instructions, so the first time a
    run would use one secfoo didn't author -- anything but a built-in or a
    file under ~/.secfoo/skills/ -- print what it is and ask. --yes, --json
    and a non-interactive terminal all skip it (never block a CI run)."""
    if yes or json_output or not _is_interactive():
        return
    confirmed: set[str] = set()
    for skill_id in skill_ids:
        if skill_id in confirmed:
            continue
        confirmed.add(skill_id)
        skill = load_skill(skill_id)
        if skill.is_trusted_source:
            continue
        where = skill.origin or str(skill.path)
        console.print(
            f"[yellow]Untrusted skill:[/] {skill.id} ({skill.name})\n"
            f"  source: {where}\n"
            f"  sha256: {skill.sha256}"
        )
        if not Confirm.ask(
            "This skill's text becomes agent instructions. Run it?", default=False, console=console
        ):
            err_console.print(f"[red]Aborted:[/] {skill.id} was not confirmed. Pass --yes to skip this prompt.")
            raise typer.Exit(code=1)


def _resolve_project_id(repo: RunRepository, target: str | None) -> int:
    resolved = resolve_target(target)
    return repo.upsert_project(
        identifier=resolved.display_name,
        display_name=_project_display_name(resolved),
        kind=resolved.kind.value,
    )


_STATUS_STYLE = {
    "success": "green",
    "failed": "red",
    "timeout": "yellow",
    "binary_not_found": "red",
    "not_configured": "red",
    "running": "cyan",
}


def _detect_agent() -> AgentId:
    """The first adapter, in registry order, whose CLI is on PATH (or, for
    `api`, whose provider key is set). Falls back to claude when nothing is
    found so the resulting error names the most common install."""
    for agent_id in ADAPTERS:
        if get_adapter(agent_id).is_available():
            return AgentId(agent_id)
    return AgentId.CLAUDE


@app.command()
def run(
    skill: list[SkillId] = typer.Option(
        [], "--skill", "-s", help="Security skill to run. Repeatable. Includes custom skills (`secfoo skills list`)."
    ),
    skill_file: Annotated[list[str] | None, typer.Option(
        "--skill-file",
        help="Run a skill straight from a Markdown file or an https:// URL, without installing it. Repeatable.",
    )] = None,
    skill_sha256: Annotated[list[str] | None, typer.Option(
        "--skill-sha256",
        help="Pin a --skill-file entry to this sha256 (lowercase hex) before it runs; matched by position "
        "against --skill-file. Only valid for a URL entry. Repeatable.",
    )] = None,
    yes: Annotated[bool, typer.Option(
        "--yes", "-y",
        help="Skip the confirmation before running a skill that isn't a built-in or a file under "
        "~/.secfoo/skills/ (a non-interactive run, e.g. --json or CI, always skips it).",
    )] = False,
    target: str | None = typer.Option(
        None, "--target", "-t", help="GitHub URL or local directory. Defaults to the current directory."
    ),
    confluence: list[str] = typer.Option(
        [], "--confluence", "-c", help="Alias of --context, kept for existing scripts. Repeatable."
    ),
    context: Annotated[list[str] | None, typer.Option(
        "--context",
        help="Documentation source for the agent to read: an https:// URL (Confluence, Jira, "
        "SharePoint, Notion, Google Docs) or a local Markdown, text, PDF, DOCX or PPTX file or "
        "folder. Repeatable, and added on top of [defaults].context in ~/.secfoo/config.toml.",
    )] = None,
    agent: str | None = typer.Option(
        None,
        "--agent",
        "-a",
        help="Which agent CLI runs the assessment. Falls back to [defaults].agent in "
        "~/.secfoo/config.toml, then to claude.",
    ),
    model: str | None = typer.Option(None, "--model", help="Model for this run; overrides configured defaults."),
    model_unchecked: bool = typer.Option(
        False, "--model-unchecked", help="Skip pre-run model validation against the agent's discovered model list."
    ),
    depth: DepthId | None = typer.Option(
        None,
        "--depth",
        "-d",
        help="quick: fast triage, top findings only (good when time is limited). "
        "standard: thorough, full checklist coverage, takes longer. Falls back to "
        "[defaults].depth in ~/.secfoo/config.toml, then to quick.",
    ),
    timeout: int | None = typer.Option(
        None,
        "--timeout",
        help="Per-skill timeout in seconds. Falls back to [defaults].timeout in "
        "~/.secfoo/config.toml, then to the agent's own default.",
    ),
    assessment: int | None = typer.Option(
        None,
        "--assessment",
        help="Attach this run to an existing assessment case file. "
        "See `secfoo assessment create`.",
    ),
    project_name: str | None = typer.Option(
        None,
        "--project-name",
        help="Friendly name for this project, shown across the dashboard instead "
        "of the raw URL/path. Only used when --assessment is omitted (a fresh "
        "assessment is being auto-created); prompted for interactively if left "
        "unset on a terminal.",
    ),
    app_id: str | None = typer.Option(
        None,
        "--app-id",
        help="Application ID to record on the auto-created assessment (e.g. from "
        "your asset inventory/CMDB). Only used when --assessment is omitted; "
        "prompted for interactively if left unset on a terminal.",
    ),
    exclude: list[str] = typer.Option(
        [],
        "--exclude",
        "-x",
        help="Path to exclude from the scan (e.g. a vendored or unrelated "
        "checked-out repo). Repeatable, and added on top of [defaults].exclude "
        "in ~/.secfoo/config.toml and the built-in exclusions.",
    ),
    fail_on: FailOn | None = typer.Option(
        None,
        "--fail-on",
        help="Exit 2 if any run reports a finding at this severity or worse "
        "(critical|high|medium|low). Falls back to [defaults].fail_on in "
        "~/.secfoo/config.toml; unset means findings never fail the command.",
    ),
    fail_scope: FailScope = typer.Option(
        FailScope.ALL,
        "--fail-scope",
        help="Which findings count toward --fail-on when scanning a diff: "
        "all (default) or changed (ignore findings tagged scope: context).",
    ),
    changed_since: Annotated[str | None, typer.Option(
        "--changed-since",
        help="Focus review on paths changed since git ref <ref> (via git diff --merge-base), "
        "leaving out-of-scope findings open.",
    )] = None,
    changed_files: Annotated[Path | None, typer.Option(
        "--changed-files",
        help="File containing newline-separated changed paths (for CI runners with precomputed diffs).",
    )] = None,
    baseline: Annotated[Path | None, typer.Option(
        "--baseline",
        help="JSON baseline file (.secfoo/baseline.json); matching active fingerprints do not trip --fail-on.",
    )] = None,
    max_cost: float | None = typer.Option(
        None,
        "--max-cost",
        min=0.0,
        help="Exit 3 if the summed reported AI spend (USD) for this invocation "
        "exceeds this amount. Checked after the runs finish (an agent CLI "
        "only reports cost on completion). Falls back to [defaults].max_cost_usd.",
    ),
    max_input_tokens: int | None = typer.Option(
        None,
        "--max-input-tokens",
        min=1,
        help="api agent only: refuse to send a prompt larger than this many input "
        "tokens, checked BEFORE the model is called (unlike --max-cost). The run "
        "fails and says how large the prompt was. Falls back to "
        "[agents.api].max_input_tokens.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Print one JSON document (per-skill outcomes, severity counts, "
        "spend, gate results) to stdout instead of the table -- for CI.",
    ),
    no_memory: bool = typer.Option(
        False,
        "--no-memory",
        help="Don't give the agent the secfoo-memory pattern tools for this run, "
        "even if `secfoo memory signup/login` has configured a key.",
    ),
    rescan: bool = typer.Option(
        False,
        "--rescan",
        help="Scan even when this exact commit was already scanned for a skill. Without it, "
        "a run on a terminal asks first; a non-interactive run (CI, --json) always scans.",
    ),
) -> None:
    """Run one or more security skills against a target using the chosen agent.

    Multiple --skill flags run concurrently, not one after another.

    Exit codes: 0 success, 1 a run failed/timed out, 2 all runs succeeded
    but the --fail-on gate tripped, 3 all runs succeeded but the --max-cost
    gate tripped.
    """
    skill_file_entries = skill_file or []
    skill_sha256_entries = skill_sha256 or []
    if len(skill_sha256_entries) > len(skill_file_entries):
        err_console.print("[red]Error:[/] more --skill-sha256 values than --skill-file entries.")
        raise typer.Exit(code=2)

    skill_ids = [s.value for s in skill]
    for index, entry in enumerate(skill_file_entries):
        expected_sha256 = skill_sha256_entries[index] if index < len(skill_sha256_entries) else None
        try:
            skill_ids.append(register_skill_file(entry, expected_sha256=expected_sha256).id)
        except (SkillLoadError, OSError, UnicodeDecodeError) as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=1) from None
    if not skill_ids:
        err_console.print("[red]Error:[/] pass at least one --skill or --skill-file.")
        raise typer.Exit(code=2)

    if changed_since is not None and changed_files is not None:
        err_console.print("[red]Error:[/] pass either --changed-since or --changed-files, not both.")
        raise typer.Exit(code=2)

    changed_file_list: list[str] | None = None
    if changed_files is not None:
        try:
            changed_file_list = load_changed_files(changed_files)
        except ChangedScopeError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=2) from None

    active_baseline: dict = {}
    expired_baseline: list = []
    if baseline is not None:
        try:
            _, active_baseline, expired_baseline = load_baseline(baseline)
        except BaselineError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=2) from None

    _confirm_untrusted_skills(skill_ids, yes=yes, json_output=json_output)

    # No --assessment means execute_runs() will auto-create one for this run.
    # On a real terminal, ask for the two fields that make that case file
    # actually trackable later instead of silently falling back to a
    # URL/path-derived name and no application ID.
    if assessment is None and _is_interactive() and not json_output:
        if project_name is None:
            try:
                default_name = _project_display_name(resolve_target(target))
            except TargetResolutionError:
                default_name = None
            project_name = Prompt.ask("Project name", default=default_name, console=console) or None
        if app_id is None:
            app_id = Prompt.ask("Application ID (optional)", default="", console=console) or None

    try:
        file_config = load_config()
        file_defaults = file_config.defaults
    except ConfigError as exc:
        err_console.print(f"[red]Error in {CONFIG_PATH}:[/] {exc}")
        raise typer.Exit(code=1) from None

    if no_memory:
        memory_module.disable_for_this_process()

    # config.toml names these as plain strings; an unknown one used to escape
    # as a ValueError traceback from the enum (#121). Only checked when the
    # config value is actually used: a --agent / --depth flag always wins.
    for key, value, choices, flag in (("agent", file_defaults.agent, AgentId, agent),
                                      ("depth", file_defaults.depth, DepthId, depth)):
        if flag is None and value and value not in {c.value for c in choices}:
            err_console.print(f"[red]Error in {CONFIG_PATH}:[/] defaults.{key} must be one of "
                              f"{', '.join(c.value for c in choices)}, got {value!r}")
            raise typer.Exit(code=1)

    if agent is None:
        if file_defaults.agent:
            agent_id = AgentId(file_defaults.agent).value
        else:
            # First run, no config: use whatever the user already has instead
            # of insisting on claude -- an installed agent CLI, or the `api`
            # agent when a provider key is already in the environment.
            detected = _detect_agent()
            how = "an API key is set" if detected is AgentId.API else "found on PATH"
            (err_console if json_output else console).print(
                f"Using agent [bold]{detected.value}[/] ({how}); pass --agent or set "
                "[defaults].agent in ~/.secfoo/config.toml to choose another."
            )
            agent_id = detected.value
    elif agent == "fake" and os.environ.get("SECFOO_FAKE_AGENT") == "1":
        agent_id = "fake"
    else:
        try:
            agent_id = AgentId(agent).value
        except ValueError:
            valid = ", ".join(a.value for a in AgentId)
            err_console.print(f"[red]Error:[/] Invalid value for '--agent' / '-a': {agent!r} is not one of {valid}.")
            raise typer.Exit(code=2) from None
    if model is not None and not model.strip():
        err_console.print("[red]Error:[/] --model must be a non-empty string")
        raise typer.Exit(code=1)

    adapter_instance = get_adapter(agent_id)
    resolved_models: dict[str, str | None] = {}
    cached_available_models = None
    for s_id in skill_ids:
        chosen_model, model_source = resolve_model(
            file_config, agent_id=agent_id, skill_id=s_id, cli_model=model
        )
        if chosen_model is not None:
            if not adapter_instance.accepts_model():
                if model_source in {"cli", "agent", "agent_skill"}:
                    err_console.print(
                        f"[red]Error:[/] Agent {agent_id!r} does not support model selection."
                    )
                    raise typer.Exit(code=1)
                (err_console if json_output else console).print(
                    f"[yellow]Warning:[/] Agent {agent_id!r} does not support model selection; "
                    f"ignoring skill default {chosen_model!r}."
                )
                chosen_model = None
            elif not model_unchecked:
                if cached_available_models is None:
                    cached_available_models = discover_models(adapter_instance)
                validation = validate_model_selection(
                    agent_id,
                    chosen_model,
                    models=cached_available_models,
                    supports_model=adapter_instance.accepts_model(),
                )
                if not validation.ok:
                    err_console.print(f"[red]Error:[/] {validation.message}")
                    raise typer.Exit(code=1)
                if validation.is_warning and validation.message:
                    (err_console if json_output else console).print(f"[yellow]Warning:[/] {validation.message}")
        resolved_models[s_id] = chosen_model

    unique_models = set(resolved_models.values())
    uniform_model = next(iter(unique_models)) if len(unique_models) == 1 else model
    if max_input_tokens is None:
        max_input_tokens = file_config.agent_max_input_tokens.get(agent_id)
    if depth is None:
        depth = DepthId(file_defaults.depth) if file_defaults.depth else DepthId.QUICK
    if timeout is None:
        timeout = file_defaults.timeout
    if fail_on is None and file_defaults.fail_on:
        fail_on = FailOn(file_defaults.fail_on)
    if max_cost is None:
        max_cost = file_defaults.max_cost_usd
    # Exclusions are additive rather than override: --exclude adds to the
    # config's list, so naming one path can't silently drop the others.
    exclude_paths = _merge_excludes(file_defaults.exclude, exclude)

    try:
        scanned_dir = resolve_target(target).path
    except TargetResolutionError:
        scanned_dir = None  # execute_runs reports the bad target below
    try:
        run_context = resolve_run_context(
            defaults_context=file_defaults.context,
            confluence_values=confluence,
            context_values=context or [],
            target_dir=scanned_dir,
            mcp_servers=file_config.mcp_servers,
        )
    except ContextSourceError as exc:
        err_console.print(f"[red]Error:[/] {escape(str(exc))}")
        raise typer.Exit(code=2) from None

    # Memory Bank: on a terminal, ask before repeating a scan of a commit that
    # was already scanned. Only here, never in execute_runs(), which the
    # dashboard and CI also call with no terminal to answer.
    if not rescan and _is_interactive() and not json_output:
        try:
            head, repeats = already_scanned_skills(skill_ids=skill_ids, target=target)
        except TargetResolutionError:
            head, repeats = None, []  # execute_runs reports the bad target below
        if head and repeats and not Confirm.ask(
            f"Commit {head[:8]} was already scanned for {', '.join(repeats)}. Scan again?",
            default=False,
            console=console,
        ):
            skill_ids = [s for s in skill_ids if s not in repeats]
            if not skill_ids:
                console.print("Nothing new to scan. Use --rescan to scan this commit again.")
                raise typer.Exit(code=0)

    task_ids: dict[str, int] = {}
    # Rich animates whenever it thinks the output is a terminal -- and
    # FORCE_COLOR=1 makes it think that even when stdout is redirected, which
    # flooded captured CI logs with spinner redraw frames. Only animate on a
    # real stdout TTY; otherwise print one line per start and per completion.
    # In --json mode nothing but the final document may reach stdout.
    live_progress = not json_output and sys.stdout.isatty()
    progress = Progress(
        SpinnerColumn(finished_text=" "),
        TextColumn("{task.description}"),
        console=console,
        disable=not live_progress,
    )

    def handle_start(skill_name: str) -> None:
        if live_progress:
            task_ids[skill_name] = progress.add_task(f"Running [bold]{skill_name}[/] via {agent_id}...", total=None)
        elif not json_output:
            console.print(f"Running {skill_name} via {agent_id}...")

    def handle_complete(skill_name: str, result_status: str) -> None:
        if not live_progress:
            if not json_output:
                console.print(f"{result_status} — {skill_name}")
            return
        style = _STATUS_STYLE.get(result_status, "white")
        task_id = task_ids.get(skill_name)
        if task_id is not None:
            progress.update(
                task_id,
                description=f"[{style}]{result_status}[/] — {skill_name}",
                total=1,
                completed=1,
            )
            progress.stop_task(task_id)

    with progress:
        try:
            run_kwargs: dict = {
                "skill_ids": skill_ids,
                "target": target,
                "confluence_urls": run_context.confluence_urls,
                "context_sources": run_context.sources,
                "mcp_servers": file_config.mcp_servers,
                "agent_id": agent_id,
                "model": uniform_model,
                "max_input_tokens": max_input_tokens,
                "depth": depth.value,
                "timeout": timeout,
                "on_skill_start": handle_start,
                "on_skill_complete": handle_complete,
                "assessment_id": assessment,
                "exclude_paths": exclude_paths,
                "changed_since": changed_since,
                "changed_files": changed_file_list,
                "project_display_name": project_name,
                "assessment_application_id": app_id,
            }
            if len(unique_models) > 1:
                run_kwargs["models_by_skill"] = resolved_models
            outcomes = execute_runs(**run_kwargs)
        except TargetResolutionError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=1) from None

    any_failed = any(o.status != "success" for o in outcomes)
    priced = [o.cost_usd for o in outcomes if o.cost_usd is not None]
    total_cost = sum(priced) if priced else None
    unpriced_runs = len(outcomes) - len(priced)

    baselined_fps = set(active_baseline) if baseline is not None else None
    if baseline is not None:
        project_ids = {getattr(o, "project_id", None) for o in outcomes if getattr(o, "project_id", None) is not None}
        if project_ids:
            with RunRepository() as repo:
                serialized = [entry.as_dict() for entry in active_baseline.values()]
                for pid in project_ids:
                    repo.replace_project_baseline(project_id=pid, entries=serialized)

    # Policy gates. Both are evaluated even when a run failed, so the JSON
    # document is complete, but a failed run always wins on exit code (1):
    # a gate verdict computed from a partial scan isn't trustworthy.
    gate_findings = None
    if fail_on is not None:
        counts_and_excluded = [
            _findings_at_or_above(
                o,
                fail_on.value,
                fail_scope=fail_scope.value,
                baselined_fingerprints=baselined_fps,
            )
            for o in outcomes
        ]
        gate_count = sum(c for c, _ in counts_and_excluded)
        excluded_count = sum(ex for _, ex in counts_and_excluded)
        gate_findings = {
            "threshold": fail_on.value,
            "count": gate_count,
            "passed": gate_count == 0,
        }
        if fail_scope is not FailScope.ALL:
            gate_findings["scope"] = fail_scope.value
        if baseline is not None:
            gate_findings["baselined_excluded"] = excluded_count
    gate_cost = None
    if max_cost is not None:
        gate_cost = {
            "max_cost_usd": max_cost,
            "total_cost_usd": total_cost,
            "unpriced_runs": unpriced_runs,
            # No reported spend at all can't be judged against a cap -- treat
            # as passed but surface unpriced_runs so CI can decide otherwise.
            "passed": total_cost is None or total_cost <= max_cost,
        }
    if any_failed:
        exit_code = EXIT_RUN_FAILED
    elif gate_cost is not None and not gate_cost["passed"]:
        exit_code = EXIT_COST_EXCEEDED
    elif gate_findings is not None and not gate_findings["passed"]:
        exit_code = EXIT_GATE_FAILED
    else:
        exit_code = 0

    if json_output:
        document = {
            "agent": agent_id,
            "depth": depth.value,
            "runs": [
                {
                    "run_uuid": o.run_uuid,
                    "skill_id": o.skill_id,
                    "skill_name": o.skill_name,
                    "model": o.model,
                    "status": o.status,
                    "failure_reason": o.failure_reason,
                    "exit_code": o.exit_code,
                    "duration_seconds": o.duration_seconds,
                    "report_path": o.report_path,
                    "input_tokens": o.input_tokens,
                    "output_tokens": o.output_tokens,
                    "cost_usd": o.cost_usd,
                    "severity": {
                        "critical": o.critical_count,
                        "high": o.high_count,
                        "medium": o.medium_count,
                        "low": o.low_count,
                        "info": o.info_count,
                    },
                    "context_sources": [
                        {"source": c.source, "type": c.type, "reached": c.reached, "notes": c.notes}
                        for c in o.context_sources
                    ],
                }
                for o in outcomes
            ],
            "total_cost_usd": total_cost,
            "unpriced_runs": unpriced_runs,
            "gates": {"findings": gate_findings, "cost": gate_cost},
            "baseline": (
                {
                    "path": str(baseline),
                    "active_entries": len(active_baseline),
                    "expired_entries": [e.as_dict() for e in expired_baseline],
                }
                if baseline is not None
                else None
            ),
            "any_run_failed": any_failed,
            "exit_code": exit_code,
        }
        # Plain print, not rich: the document must be byte-exact JSON.
        print(json.dumps(document, indent=2))
    else:
        table = Table(title="Assessment results")
        table.add_column("Skill")
        table.add_column("Status")
        table.add_column("Duration")
        table.add_column("Findings (C/H/M/L)")
        table.add_column("Cost", justify="right")
        table.add_column("Run ID")

        for outcome in outcomes:
            style = _STATUS_STYLE.get(outcome.status, "white")
            duration = f"{outcome.duration_seconds:.1f}s" if outcome.duration_seconds else "-"
            status_cell = f"[{style}]{outcome.status}[/]"
            if outcome.failure_reason:
                status_cell += f"\n[dim]{escape(outcome.failure_reason)}[/]"
            table.add_row(
                outcome.skill_name,
                status_cell,
                duration,
                f"{outcome.critical_count}/{outcome.high_count}/{outcome.medium_count}/{outcome.low_count}",
                format_cost(outcome.cost_usd),
                outcome.run_uuid,
            )

        console.print(table)
        if total_cost is not None:
            console.print(f"AI spend for this run: [bold]{format_cost(total_cost)}[/]")
        if gate_findings is not None:
            verdict = "[green]passed[/]" if gate_findings["passed"] else "[red]FAILED[/]"
            extra = (
                f" ({gate_findings['baselined_excluded']} excluded by baseline)"
                if gate_findings.get("baselined_excluded")
                else ""
            )
            scope_note = f", scope={gate_findings['scope']}" if "scope" in gate_findings else ""
            console.print(
                f"Findings gate (--fail-on {gate_findings['threshold']}{scope_note}): "
                f"{verdict} -- {gate_findings['count']} finding(s) at or above threshold{extra}"
            )
        if expired_baseline:
            console.print(
                f"[yellow]Expired baseline entries ({len(expired_baseline)}, counted again):[/]"
            )
            for entry in expired_baseline:
                console.print(
                    f"  {entry.fingerprint[:12]}  {entry.skill}  {entry.severity}  "
                    f"{entry.title} (expired {entry.expires})"
                )
        if gate_cost is not None:
            verdict = "[green]passed[/]" if gate_cost["passed"] else "[red]FAILED[/]"
            console.print(
                f"Cost gate (--max-cost {format_cost(max_cost)}): {verdict} "
                f"-- reported spend {format_cost(total_cost)}"
                + (f", {unpriced_runs} run(s) unpriced" if unpriced_runs else "")
            )
        line = _runtime_summary_line(outcomes)
        if line:
            console.print(line)
        console.print("Run [bold]secfoo serve[/] to view full reports in your browser.")

    if exit_code:
        raise typer.Exit(code=exit_code)


def _runtime_summary_line(outcomes) -> str | None:
    """#80: '3 of 12 findings are reached in production: D2 (POST /upload, anonymous), ...'
    -- only when runtime data exists for the scanned project. Never fails a run."""
    try:
        from secfoo.runtime.developer import RuntimeLookup

        with RunRepository() as repo:
            project_ids = {run.project_id for o in outcomes if (run := repo.get_run(o.run_uuid)) is not None}
            lookup = RuntimeLookup(repo)
            rows = [row for pid in project_ids
                    for _, row in repo.list_structured_findings(skill_ids=["sca-reachability"], project_id=pid,
                                                                status="open")]
            states = [(row, lookup.for_finding("sca-reachability", row)) for row in rows]
    except Exception:  # noqa: BLE001 -- a summary line must never break `secfoo run`
        return None
    if not any(runtime.state != "none" for _, runtime in states):
        return None
    reached = [(row, runtime) for row, runtime in states if runtime.is_reached]
    if not reached:
        return f"Runtime: none of {len(states)} open SCA finding(s) are reached in production yet."
    examples = []
    for row, runtime in reached[:3]:
        top = runtime.routes[0] if runtime.routes else {}
        where = ", ".join(x for x in (top.get("route"), top.get("auth")) if x)
        examples.append(f"{row.get('current_ref') or row['fingerprint'][:8]} ({where})" if where else row.get("current_ref", ""))
    more = ", ..." if len(reached) > 3 else ""
    return (f"[bold red]{len(reached)} of {len(states)} findings are reached in production:[/] "
            f"{', '.join(examples)}{more}")


@app.command(name="list")
def list_runs(
    project: str | None = typer.Option(None, "--project", "-p", help="Filter by project name/URL substring."),
    limit: int = typer.Option(50, "--limit", help="Maximum runs to show."),
    status: str | None = typer.Option(None, "--status", help="Filter by run status."),
) -> None:
    """List past assessment runs."""
    with RunRepository() as repo:
        project_id = None
        if project:
            matches = [
                p for p in repo.list_projects()
                if project.lower() in p.display_name.lower() or project.lower() in p.identifier.lower()
            ]
            if not matches:
                console.print(f"[yellow]No project matches {project!r}.[/]")
                return
            project_id = matches[0].id

        runs = repo.list_runs(project_id=project_id, limit=limit, status=status)

    if not runs:
        console.print("No runs found.")
        return

    table = Table(title="Assessment runs")
    table.add_column("Started")
    table.add_column("Project")
    table.add_column("Skill")
    table.add_column("Agent")
    table.add_column("Model")
    table.add_column("Status")
    table.add_column("Cost", justify="right")
    table.add_column("Run ID")

    for r in runs:
        style = _STATUS_STYLE.get(r.status, "white")
        table.add_row(
            r.started_at.split("T")[0] + " " + r.started_at.split("T")[1][:8],
            r.project_display_name or "",
            r.skill_name,
            r.agent_id,
            r.model or "-",
            f"[{style}]{r.status}[/]",
            format_cost(r.cost_usd),
            r.run_uuid,
        )
    console.print(table)


@app.command()
def show(
    run_uuid: str,
    json_output: bool = typer.Option(False, "--json", help="Print the run record as JSON instead of the report."),
) -> None:
    """Show a single assessment run's report."""
    with RunRepository() as repo:
        record = repo.get_run(run_uuid)

    if record is None:
        err_console.print(f"[red]No run found with id {run_uuid!r}.[/]")
        raise typer.Exit(code=1)

    if json_output:
        console.print_json(json.dumps(record.__dict__))
        return

    model_part = f" ({record.model})" if record.model else ""
    console.print(f"[bold]{record.skill_name}[/] via {record.agent_id}{model_part} — status: {record.status}")
    if record.report_path and Path(record.report_path).exists():
        # The report is Markdown, not Rich markup: `[key]` and `:lock:` in it are plain text.
        report = Path(record.report_path).read_text(encoding="utf-8", errors="replace")
        console.print(report, markup=False, emoji=False)
    else:
        console.print("[yellow]No report content available for this run.[/]")


serve_app = typer.Typer(
    name="serve", invoke_without_command=True,
    help="Launch the local web dashboard (and runtime ingest API). `secfoo serve key` manages its API keys.",
)
serve_key_app = typer.Typer(name="key", help="API keys for runtime sensors and the CLI on this server (#66).")
serve_app.add_typer(serve_key_app, name="key")
app.add_typer(serve_app, name="serve")


def _ensure_port_free(host: str, port: int, *, replace: bool) -> None:
    """Exits with a clear fix instead of letting uvicorn fail with a raw
    bind error. Never stops a process unless it's recognizably another
    `secfoo serve` -- an unidentified or unrelated owner is never touched,
    `--replace` or not."""
    from secfoo.web.port_guard import find_owner, port_in_use, stop_gracefully

    if not port_in_use(host, port):
        return
    owner = find_owner(port)
    if replace and owner is not None and owner.is_secfoo_serve:
        console.print(f"[yellow]{host}:{port} is already in use by another `secfoo serve`[/] (pid {owner.pid}) — stopping it.")
        if stop_gracefully(owner) and not port_in_use(host, port):
            return
        err_console.print(f"[red]Error:[/] couldn't stop pid {owner.pid} in time. Stop it yourself and try again.")
        raise typer.Exit(code=1)
    if replace and owner is not None:
        err_console.print(
            f"[red]Error:[/] {host}:{port} is in use by pid {owner.pid} ({owner.command}), which doesn't look "
            "like `secfoo serve` -- refusing to stop it. Free the port yourself, or use a different --port."
        )
        raise typer.Exit(code=1)
    hint = f"pid {owner.pid} ({owner.command})" if owner else "another process"
    err_console.print(
        f"[red]Error:[/] {host}:{port} is already in use by {hint}.\n"
        f"  Find it:   lsof -i :{port}\n"
        "  Stop it:   kill <pid>\n"
        "  Or:        secfoo serve --port <other-port>\n"
        "  Or, if it's an old `secfoo serve`: secfoo serve --replace"
    )
    raise typer.Exit(code=1)


@serve_app.callback()
def serve(
    ctx: typer.Context,
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8787,
    replace: Annotated[bool, typer.Option(
        "--replace",
        help="If --host/--port is already taken by another `secfoo serve` (checked by inspecting its command "
        "line), stop it first and take over. Never stops anything else -- an unrelated or unidentified "
        "process is left alone and reported instead.",
    )] = False,
    allow_insecure_runtime: Annotated[bool, typer.Option(
        "--allow-insecure-runtime",
        help="Accept runtime API keys over plain HTTP on a non-loopback --host. Prefer TLS in front instead.",
    )] = False,
    runtime_recheck_hours: Annotated[float, typer.Option(
        "--runtime-recheck-hours",
        help="Re-check running package versions against OSV this often (#68). 0 disables.",
    )] = 6.0,
    allow_host: Annotated[list[str] | None, typer.Option(
        "--allow-host",
        help="Also answer to this host name (repeatable), e.g. a port-forwarding or reverse-proxy name. "
        "Requests naming any other host are refused, which blocks DNS rebinding.",
    )] = None,
) -> None:
    """Launch the local web dashboard."""
    if ctx.invoked_subcommand is not None:
        return
    import uvicorn

    from secfoo.web.app import create_app

    _ensure_port_free(host, port, replace=replace)
    if runtime_recheck_hours > 0:
        _start_runtime_recheck(runtime_recheck_hours)
    console.print(f"Serving dashboard at [bold]http://{host}:{port}[/]")
    from secfoo.web.security import is_loopback

    if not is_loopback(host):
        err_console.print(
            f"[yellow]Warning:[/] --host {host} is reachable from other machines. The dashboard has no login: "
            "anyone who can reach it can read every report and start agent runs. Prefer 127.0.0.1 "
            "(or an SSH tunnel / authenticating reverse proxy)."
        )
    app = create_app(bind_host=host, allow_insecure_runtime=allow_insecure_runtime, allow_hosts=allow_host or ())
    uvicorn.run(app, host=host, port=port)


def _start_runtime_recheck(hours: float) -> None:
    """Background OSV re-check of running versions (#68). Only does anything
    once runtime data exists; never stops the server."""
    import threading

    def loop() -> None:
        from secfoo.runtime.inventory import recheck

        stop = threading.Event()
        while not stop.wait(hours * 3600):
            try:
                with RunRepository() as repo:
                    recheck(repo)
            except Exception:  # noqa: BLE001, S112 -- OSV down or a bad row: try again next interval
                continue

    threading.Thread(target=loop, name="secfoo-runtime-recheck", daemon=True).start()


@serve_key_app.command(name="create")
def serve_key_create(
    name: Annotated[str, typer.Option("--name", help="A label, e.g. payments-prod-sensor.")],
    project: Annotated[str | None, typer.Option(
        "--project", help="Limit the key to one project (id, name or path/URL). Default: every project.",
    )] = None,
    runtime_only: Annotated[bool, typer.Option(
        "--runtime-only", help="Only allow the runtime endpoints (recommended for production clusters).",
    )] = False,
) -> None:
    """Issue an API key. It is shown once: store it in a secret, never in an image."""
    from secfoo.runtime import keys as keys_module

    with RunRepository() as repo:
        project_id = None
        if project is not None:
            project_id = repo.resolve_project_ref(project)
            if project_id is None:
                err_console.print(f"[red]Error:[/] no single project matches {project!r}.")
                raise typer.Exit(code=1)
        key, record = keys_module.create_key(
            repo.connection, name=name, scope="runtime" if runtime_only else "all", project_id=project_id
        )
    err_console.print(f"Created key {record.id} ({record.name}, scope {record.scope}). It won't be shown again:")
    print(key)  # stdout, so `KEY=$(secfoo serve key create ...)` captures only the key


@serve_key_app.command(name="list")
def serve_key_list() -> None:
    """Keys on this server (never the keys themselves)."""
    from secfoo.runtime import keys as keys_module

    table = Table(show_header=True, header_style="bold")
    for column in ("id", "name", "prefix", "scope", "project", "created", "last used", "status"):
        table.add_column(column)
    with RunRepository() as repo:
        for k in keys_module.list_keys(repo.connection):
            table.add_row(str(k.id), k.name, k.key_prefix + "…", k.scope, str(k.project_id or "all"),
                          k.created_at[:19], (k.last_used_at or "-")[:19], "active" if k.active else "revoked")
    console.print(table)


@serve_key_app.command(name="revoke")
def serve_key_revoke(key_id: Annotated[int, typer.Argument(help="Key id from `secfoo serve key list`.")]) -> None:
    """Revoke a key. Sensors and CLIs using it are rejected from the next request."""
    from secfoo.runtime import keys as keys_module

    with RunRepository() as repo:
        if not keys_module.revoke_key(repo.connection, key_id):
            err_console.print(f"[red]Error:[/] no active key with id {key_id}.")
            raise typer.Exit(code=1)
    console.print(f"Revoked key {key_id}.")


@app.command()
def agents() -> None:
    """List known agent adapters, whether their CLI is installed, and their MCP support."""
    table = Table(title="Agent adapters")
    table.add_column("Agent ID")
    table.add_column("Binary")
    table.add_column("Available")
    table.add_column("MCP")

    for agent_id in ADAPTERS:
        adapter = get_adapter(agent_id)
        available = adapter.is_available()
        avail_style = "green" if available else "red"
        mcp_support = mcp_module.CANONICAL_MCP_SUPPORT.get(agent_id)
        mechanism = mcp_support.mechanism if mcp_support else "none"
        if mechanism == "per-run":
            mcp_style = "green"
        elif mechanism == "sync":
            mcp_style = "cyan"
        else:
            mcp_style = "dim"
        table.add_row(
            agent_id,
            adapter.binary,
            f"[{avail_style}]{'yes' if available else 'no'}[/]",
            f"[{mcp_style}]{mechanism}[/]",
        )
    console.print(table)


@app.command()
def models(
    agent: AgentId | None = typer.Option(None, "--agent", "-a", help="Show models for a specific agent."),
    refresh: bool = typer.Option(False, "--refresh", help="Bypass the 24h cache and query live sources."),
    json_output: bool = typer.Option(False, "--json", help="Print available models as JSON."),
) -> None:
    """List models available for each installed agent (or for --agent)."""
    if agent is not None:
        target_ids = [agent.value]
    else:
        target_ids = [aid for aid in ADAPTERS if get_adapter(aid).is_available()]

    payload = []
    for agent_id in target_ids:
        adapter_inst = get_adapter(agent_id)
        supports = adapter_inst.accepts_model()
        found = discover_models(adapter_inst, refresh=refresh) if supports else []
        payload.append(
            {
                "agent": agent_id,
                "available": adapter_inst.is_available(),
                "supports_model": supports,
                "models": [
                    {
                        "id": m.id,
                        "display_name": m.display_name,
                        "source": m.source,
                        "verified_at": m.verified_at,
                    }
                    for m in found
                ],
            }
        )

    if json_output:
        print(json.dumps({"agents": payload}, indent=2))
        return

    if not payload:
        console.print(
            "No agents found on PATH and no API keys set. Pass [bold]--agent <id>[/] to inspect a specific adapter."
        )
        return

    table = Table(title="Available models")
    table.add_column("Agent")
    table.add_column("Model ID")
    table.add_column("Display name")
    table.add_column("Source")
    for entry in payload:
        if not entry["supports_model"]:
            table.add_row(entry["agent"], "-", "Model selection not supported", "none")
            continue
        if not entry["models"]:
            table.add_row(entry["agent"], "-", "No models discovered (set a provider API key or check CLI)", "-")
            continue
        for m in entry["models"]:
            src = m["source"]
            if src == "curated":
                ver = f", verified {m['verified_at']}" if m["verified_at"] else ""
                src_label = f"[yellow]curated (unverified{ver})[/]"
            else:
                src_label = f"[green]{src}[/]"
            table.add_row(entry["agent"], m["id"], m["display_name"] or m["id"], src_label)
    console.print(table)


class CostGroup(str, Enum):
    AGENT = "agent"
    SKILL = "skill"
    PROJECT = "project"
    MODEL = "model"


@app.command()
def cost(
    by: CostGroup = typer.Option(CostGroup.AGENT, "--by", help="Group spend by agent, skill, project, or model."),
    since: str | None = typer.Option(
        None, "--since", help="Only count runs started on or after this date, YYYY-MM-DD.", callback=_validate_date
    ),
    project: str | None = typer.Option(
        None, "--project", "-p", help="Only count one project (name/URL substring)."
    ),
) -> None:
    """Show AI spend (tokens and cost) across past runs."""
    with RunRepository() as repo:
        project_id = None
        if project:
            needle = project.lower()
            matches = [
                p for p in repo.list_projects()
                if needle in p.display_name.lower() or needle in p.identifier.lower()
            ]
            if not matches:
                console.print(f"[yellow]No project matches {project!r}.[/]")
                return
            if len(matches) > 1:
                names = ", ".join(p.display_name for p in matches)
                err_console.print(f"[red]{project!r} matches several projects ({names}) -- be more specific.[/]")
                raise typer.Exit(code=1)
            project_id = matches[0].id
        rows = repo.cost_summary(group_by=by.value, since=since, project_id=project_id)

    if not rows:
        console.print("No runs found.")
        return

    table = Table(title=f"AI spend by {by.value}" + (f" since {since}" if since else ""))
    table.add_column(by.value.capitalize())
    table.add_column("Runs", justify="right")
    table.add_column("Input tokens", justify="right")
    table.add_column("Output tokens", justify="right")
    table.add_column("Cost", justify="right")
    for row in rows:
        table.add_row(
            row.label,
            str(row.runs),
            format_tokens(row.input_tokens),
            format_tokens(row.output_tokens),
            format_cost(row.cost_usd),
        )
    table.add_section()
    table.add_row(
        "[bold]Total[/]",
        str(sum(r.runs for r in rows)),
        format_tokens(sum_optional(r.input_tokens for r in rows)),
        format_tokens(sum_optional(r.output_tokens for r in rows)),
        f"[bold]{format_cost(sum_optional(r.cost_usd for r in rows))}[/]",
    )
    console.print(table)

    unpriced = sum(r.unpriced_runs for r in rows)
    if unpriced:
        console.print(
            f"[yellow]{unpriced} run(s) have no cost recorded[/] -- their agent doesn't report it "
            "(cursor, agy), or they ran before cost tracking existed."
        )


@assessment_app.command(name="create")
def assessment_create(
    project: str | None = typer.Option(
        None,
        "--project",
        "-p",
        help="Public GitHub repo URL or local directory. Defaults to the current directory.",
    ),
    name: str | None = typer.Option(
        None, "--name", help="Friendly project name to display. Defaults to the name derived from --project."
    ),
    assessment_type: AssessmentTypeId = typer.Option(..., "--type", help="internal or third-party."),
    status: AssessmentStatusId = typer.Option(AssessmentStatusId.READY.value, "--status"),
    app_id: str | None = typer.Option(None, "--app-id", help="Application ID."),
    sar: str | None = typer.Option(None, "--sar", help="Security Assessment Request number."),
    reviewer: str | None = typer.Option(None, "--reviewer"),
    review_date: str | None = typer.Option(None, "--review-date"),
    notes: str | None = typer.Option(None, "--notes"),
) -> None:
    """Create a new assessment case file that runs (and file attachments) can attach to."""
    try:
        with RunRepository() as repo:
            project_id = _resolve_project_id(repo, project)
            if name:
                repo.rename_project(project_id, name)
            assessment_id = repo.create_assessment(
                project_id=project_id,
                assessment_type=_db_assessment_type(assessment_type),
                status=status.value,
                application_id=app_id,
                sar_number=sar,
                reviewer=reviewer,
                review_date=review_date,
                notes=notes,
            )
    except TargetResolutionError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Created assessment [bold]{assessment_id}[/].")


@assessment_app.command(name="list")
def assessment_list(
    assessment_type: AssessmentTypeId | None = typer.Option(None, "--type"),
    status: AssessmentStatusId | None = typer.Option(None, "--status"),
    search: str | None = typer.Option(None, "--search"),
) -> None:
    """List assessment case files."""
    with RunRepository() as repo:
        assessments = repo.list_assessments(
            assessment_type=_db_assessment_type(assessment_type) if assessment_type else None,
            status=status.value if status else None,
            search=search,
        )

    if not assessments:
        console.print("No assessments found.")
        return

    table = Table(title="Assessments")
    table.add_column("ID")
    table.add_column("Project")
    table.add_column("Type")
    table.add_column("Status")
    table.add_column("Application ID")
    table.add_column("Security Assessment Request")
    table.add_column("Findings")
    table.add_column("Responsible AI")
    for a in assessments:
        findings = f"{a.critical_count}C {a.high_count}H {a.medium_count}M {a.low_count}L {a.info_count}I"
        responsible_ai = f"{a.responsible_ai_risk} ({a.responsible_ai_status})" if a.responsible_ai_risk else "-"
        table.add_row(
            str(a.id),
            a.project_display_name or "",
            a.assessment_type,
            a.status,
            a.application_id or "-",
            a.sar_number or "-",
            findings,
            responsible_ai,
        )
    console.print(table)


@assessment_app.command(name="show")
def assessment_show(assessment_id: int) -> None:
    """Show a single assessment's details, attachments, and attached runs."""
    with RunRepository() as repo:
        a = repo.get_assessment(assessment_id)
        if a is None:
            err_console.print(f"[red]No assessment found with id {assessment_id}.[/]")
            raise typer.Exit(code=1)
        attachments = repo.list_attachments(assessment_id)
        runs = repo.list_runs(assessment_id=assessment_id, limit=200)

    console.print(f"[bold]Assessment {a.id}[/] — {a.project_display_name} ({a.assessment_type})")
    console.print(f"Status: {a.status}")
    console.print(f"Application ID: {a.application_id or '-'}")
    console.print(f"Security Assessment Request: {a.sar_number or '-'}")
    console.print(f"Reviewer: {a.reviewer or '-'}    Review date: {a.review_date or '-'}")
    if a.notes:
        console.print(f"Notes: {a.notes}")
    console.print(
        f"Findings: {a.critical_count} critical, {a.high_count} high, {a.medium_count} medium, "
        f"{a.low_count} low, {a.info_count} info"
    )
    if a.responsible_ai_risk:
        console.print(f"Responsible AI: {a.responsible_ai_risk} ({a.responsible_ai_status})")

    if runs:
        table = Table(title="Attached runs")
        table.add_column("Started")
        table.add_column("Skill")
        table.add_column("Agent")
        table.add_column("Status")
        table.add_column("Run ID")
        for r in runs:
            style = _STATUS_STYLE.get(r.status, "white")
            table.add_row(r.started_at.split("T")[0], r.skill_name, r.agent_id, f"[{style}]{r.status}[/]", r.run_uuid)
        console.print(table)

    if attachments:
        table = Table(title="Attachments")
        table.add_column("File")
        table.add_column("Kind")
        table.add_column("Uploaded")
        for att in attachments:
            table.add_row(att.original_name, att.attachment_kind, att.uploaded_at.split("T")[0])
        console.print(table)


@assessment_app.command(name="update")
def assessment_update(
    assessment_id: int,
    status: AssessmentStatusId | None = typer.Option(None, "--status"),
    app_id: str | None = typer.Option(None, "--app-id"),
    sar: str | None = typer.Option(None, "--sar"),
    reviewer: str | None = typer.Option(None, "--reviewer"),
    review_date: str | None = typer.Option(None, "--review-date"),
    notes: str | None = typer.Option(None, "--notes"),
) -> None:
    """Update fields on an existing assessment."""
    fields: dict[str, object] = {}
    if status is not None:
        fields["status"] = status.value
    if app_id is not None:
        fields["application_id"] = app_id
    if sar is not None:
        fields["sar_number"] = sar
    if reviewer is not None:
        fields["reviewer"] = reviewer
    if review_date is not None:
        fields["review_date"] = review_date
    if notes is not None:
        fields["notes"] = notes

    if not fields:
        err_console.print("[yellow]Nothing to update — pass at least one field.[/]")
        raise typer.Exit(code=1)

    with RunRepository() as repo:
        if repo.get_assessment(assessment_id) is None:
            err_console.print(f"[red]No assessment found with id {assessment_id}.[/]")
            raise typer.Exit(code=1)
        repo.update_assessment(assessment_id, **fields)
    console.print(f"Updated assessment [bold]{assessment_id}[/].")


@assessment_app.command(name="upload")
def assessment_upload(assessment_id: int, file_path: Path) -> None:
    """Attach a file to an assessment. AI-BOM files (name containing
    'ai-bom', .json or .csv) are parsed immediately into a model/tool
    inventory.
    """
    if not file_path.exists():
        err_console.print(f"[red]File not found: {file_path}[/]")
        raise typer.Exit(code=1)

    with RunRepository() as repo:
        if repo.get_assessment(assessment_id) is None:
            err_console.print(f"[red]No assessment found with id {assessment_id}.[/]")
            raise typer.Exit(code=1)

        kind = infer_attachment_kind(file_path.name)
        dest_dir = attachment_dir(assessment_id)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / file_path.name
        shutil.copyfile(file_path, dest)

        attachment_id = repo.add_attachment(
            assessment_id=assessment_id,
            file_path=str(dest),
            original_name=file_path.name,
            attachment_kind=kind,
        )

        if kind == "ai_bom":
            try:
                summary = parse_ai_bom(dest)
            except AIBOMParseError as exc:
                err_console.print(f"[yellow]Uploaded, but AI-BOM parsing failed:[/] {exc}")
            else:
                items = [{"kind": "model", **m} for m in summary.models] + [
                    {"kind": "tool", **t} for t in summary.tools
                ]
                repo.add_ai_bom_items(attachment_id, items)
                console.print(f"Parsed {len(summary.models)} model(s), {len(summary.tools)} tool(s).")

    console.print(f"Uploaded [bold]{file_path.name}[/] to assessment {assessment_id}.")


@assessment_app.command(name="delete")
def assessment_delete(assessment_id: int) -> None:
    """Delete an assessment. Attached runs are detached, not deleted; attachments are removed."""
    with RunRepository() as repo:
        if repo.get_assessment(assessment_id) is None:
            err_console.print(f"[red]No assessment found with id {assessment_id}.[/]")
            raise typer.Exit(code=1)
        repo.delete_assessment(assessment_id)
    console.print(f"Deleted assessment [bold]{assessment_id}[/].")


@exception_app.command(name="create")
def exception_create(
    project: str | None = typer.Option(
        None, "--project", "-p", help="Public GitHub repo URL or local directory. Defaults to the current directory."
    ),
    title: str = typer.Option(..., "--title", help="Short description of what's being accepted."),
    justification: str = typer.Option(..., "--justification", help="Why this risk is being accepted."),
    granted_by: str = typer.Option(..., "--granted-by", help="Who approved this exception."),
    expires_at: str = typer.Option(
        ..., "--expires-at", help="Expiry date, YYYY-MM-DD.", callback=_validate_date
    ),
    standard_or_control: str | None = typer.Option(
        None, "--control", help="CCM domain code or standard clause this exception covers, e.g. IAM or 'SOC 2 CC6.1'."
    ),
    assessment_id: int | None = typer.Option(None, "--assessment", help="Optionally scope to one assessment."),
) -> None:
    """Grant a risk acceptance / waiver against a project."""
    try:
        with RunRepository() as repo:
            project_id = _resolve_project_id(repo, project)
            new_id = repo.create_exception(
                project_id=project_id,
                title=title,
                justification=justification,
                granted_by=granted_by,
                expires_at=expires_at,
                standard_or_control=standard_or_control,
                assessment_id=assessment_id,
            )
    except TargetResolutionError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Created exception [bold]{new_id}[/], expiring {expires_at}.")


@exception_app.command(name="list")
def exception_list(
    status: str | None = typer.Option(None, "--status", help="active or revoked."),
) -> None:
    """List exceptions, soonest-expiring first."""
    with RunRepository() as repo:
        exceptions = repo.list_exceptions(status=status)

    if not exceptions:
        console.print("No exceptions found.")
        return

    table = Table(title="Exceptions")
    table.add_column("ID")
    table.add_column("Project")
    table.add_column("Title")
    table.add_column("Control")
    table.add_column("Status")
    table.add_column("Expires")
    for e in exceptions:
        past_expiry = e.status == "active" and e.expires_at < _now_iso()
        style = "red" if past_expiry else "white"
        table.add_row(
            str(e.id),
            e.project_display_name or "",
            e.title,
            e.standard_or_control or "-",
            e.status,
            f"[{style}]{e.expires_at}[/]",
        )
    console.print(table)


@exception_app.command(name="show")
def exception_show(exception_id: int) -> None:
    """Show a single exception's details."""
    with RunRepository() as repo:
        e = repo.get_exception(exception_id)
    if e is None:
        err_console.print(f"[red]No exception found with id {exception_id}.[/]")
        raise typer.Exit(code=1)

    console.print(f"[bold]Exception {e.id}[/] — {e.project_display_name}")
    console.print(f"Title: {e.title}")
    console.print(f"Control/standard: {e.standard_or_control or '-'}")
    console.print(f"Justification: {e.justification}")
    console.print(f"Granted by: {e.granted_by}")
    console.print(f"Status: {e.status}")
    console.print(f"Created: {e.created_at.split('T')[0]}    Expires: {e.expires_at}")


@exception_app.command(name="update")
def exception_update(
    exception_id: int,
    status: str | None = typer.Option(None, "--status", help="active or revoked."),
    expires_at: str | None = typer.Option(
        None, "--expires-at", help="Expiry date, YYYY-MM-DD.", callback=_validate_date
    ),
    justification: str | None = typer.Option(None, "--justification"),
) -> None:
    """Update an exception -- e.g. revoke it, or extend its expiry."""
    fields: dict[str, object] = {}
    if status is not None:
        fields["status"] = status
    if expires_at is not None:
        fields["expires_at"] = expires_at
    if justification is not None:
        fields["justification"] = justification

    if not fields:
        err_console.print("[yellow]Nothing to update — pass at least one field.[/]")
        raise typer.Exit(code=1)

    with RunRepository() as repo:
        if repo.get_exception(exception_id) is None:
            err_console.print(f"[red]No exception found with id {exception_id}.[/]")
            raise typer.Exit(code=1)
        repo.update_exception(exception_id, **fields)
    console.print(f"Updated exception [bold]{exception_id}[/].")


@exception_app.command(name="delete")
def exception_delete(exception_id: int) -> None:
    """Delete an exception record."""
    with RunRepository() as repo:
        if repo.get_exception(exception_id) is None:
            err_console.print(f"[red]No exception found with id {exception_id}.[/]")
            raise typer.Exit(code=1)
        repo.delete_exception(exception_id)
    console.print(f"Deleted exception [bold]{exception_id}[/].")


@miss_app.command(name="create")
def miss_create(
    project: str | None = typer.Option(
        None, "--project", "-p", help="Public GitHub repo URL or local directory. Defaults to the current directory."
    ),
    title: str = typer.Option(..., "--title", help="What was found."),
    discovered_at: str = typer.Option(
        ..., "--discovered-at", help="When it was found, YYYY-MM-DD.", callback=_validate_date
    ),
    description: str | None = typer.Option(None, "--description"),
    discovered_by: str | None = typer.Option(None, "--discovered-by", help="Who/what found it (incident, pen test, ...)."),
    run: str | None = typer.Option(None, "--run", help="Run UUID of the threat model that should have caught this, if known."),
) -> None:
    """Record a threat found after build that an earlier threat model missed.

    Nothing in a report can know what it missed -- this is recorded by
    hand, the same rationale as `secfoo exception create`.
    """
    try:
        with RunRepository() as repo:
            project_id = _resolve_project_id(repo, project)
            run_id = None
            if run:
                run_record = repo.get_run(run)
                if run_record is None:
                    err_console.print(f"[red]No run found with id {run}.[/]")
                    raise typer.Exit(code=1)
                run_id = run_record.id
            new_id = repo.create_post_build_finding(
                project_id=project_id, title=title, discovered_at=discovered_at,
                description=description, discovered_by=discovered_by, run_id=run_id,
            )
    except TargetResolutionError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Recorded post-build finding [bold]{new_id}[/].")


@miss_app.command(name="list")
def miss_list() -> None:
    """List threats found post-build, most recent first."""
    with RunRepository() as repo:
        findings = repo.list_post_build_findings()

    if not findings:
        console.print("No post-build findings recorded.")
        return

    table = Table(title="Post-build findings")
    table.add_column("ID")
    table.add_column("Project")
    table.add_column("Title")
    table.add_column("Discovered by")
    table.add_column("Discovered")
    for f in findings:
        table.add_row(
            str(f.id), f.project_display_name or "", f.title, f.discovered_by or "-", f.discovered_at,
        )
    console.print(table)


@miss_app.command(name="show")
def miss_show(finding_id: int) -> None:
    """Show a single post-build finding's details."""
    with RunRepository() as repo:
        f = repo.get_post_build_finding(finding_id)
    if f is None:
        err_console.print(f"[red]No post-build finding found with id {finding_id}.[/]")
        raise typer.Exit(code=1)

    console.print(f"[bold]Post-build finding {f.id}[/] — {f.project_display_name}")
    console.print(f"Title: {f.title}")
    if f.description:
        console.print(f"Description: {f.description}")
    console.print(f"Discovered by: {f.discovered_by or '-'}    Discovered: {f.discovered_at}")
    if f.run_id:
        console.print(f"Missed by run (internal id): {f.run_id}")


@miss_app.command(name="delete")
def miss_delete(finding_id: int) -> None:
    """Delete a post-build finding record."""
    with RunRepository() as repo:
        if repo.get_post_build_finding(finding_id) is None:
            err_console.print(f"[red]No post-build finding found with id {finding_id}.[/]")
            raise typer.Exit(code=1)
        repo.delete_post_build_finding(finding_id)
    console.print(f"Deleted post-build finding [bold]{finding_id}[/].")


@accept_app.command(name="create")
def accept_create(
    project: str | None = typer.Option(
        None, "--project", "-p", help="Public GitHub repo URL or local directory. Defaults to the current directory."
    ),
    threat_id: str = typer.Option(..., "--threat-id", help="The Threat Register row ID from the report, e.g. T4."),
    title: str = typer.Option(..., "--title", help="Short description of the threat being accepted."),
    justification: str = typer.Option(..., "--justification", help="Why this risk is being accepted."),
    accepted_by: str = typer.Option(..., "--accepted-by", help="Who is accepting this risk."),
    expires_at: str | None = typer.Option(
        None, "--expires-at", help="Optional review-by date, YYYY-MM-DD.", callback=_validate_date
    ),
    run: str | None = typer.Option(None, "--run", help="Run UUID this threat came from, if known."),
) -> None:
    """Record a human risk acceptance for one threat from a Threat Register.

    This is the loop-back a person actually uses to accept a threat -- a
    named owner and justification, tracked independently of whatever
    Disposition the model itself wrote into the report. Same rationale as
    `secfoo exception create` for architecture findings.
    """
    try:
        with RunRepository() as repo:
            project_id = _resolve_project_id(repo, project)
            run_id = None
            if run:
                run_record = repo.get_run(run)
                if run_record is None:
                    err_console.print(f"[red]No run found with id {run}.[/]")
                    raise typer.Exit(code=1)
                run_id = run_record.id
            new_id = repo.create_threat_acceptance(
                project_id=project_id, threat_ref=threat_id, title=title, justification=justification,
                accepted_by=accepted_by, expires_at=expires_at, run_id=run_id,
            )
    except TargetResolutionError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Recorded acceptance [bold]{new_id}[/] for {threat_id}, accepted by {accepted_by}.")


@accept_app.command(name="list")
def accept_list(
    status: str | None = typer.Option(None, "--status", help="active or revoked."),
) -> None:
    """List recorded threat acceptances, most recent first."""
    with RunRepository() as repo:
        acceptances = repo.list_threat_acceptances(status=status)

    if not acceptances:
        console.print("No threat acceptances recorded.")
        return

    table = Table(title="Threat acceptances")
    table.add_column("ID")
    table.add_column("Project")
    table.add_column("Threat")
    table.add_column("Title")
    table.add_column("Accepted by")
    table.add_column("Status")
    for a in acceptances:
        table.add_row(
            str(a.id), a.project_display_name or "", a.threat_ref, a.title, a.accepted_by, a.status,
        )
    console.print(table)


@accept_app.command(name="show")
def accept_show(acceptance_id: int) -> None:
    """Show a single threat acceptance's details."""
    with RunRepository() as repo:
        a = repo.get_threat_acceptance(acceptance_id)
    if a is None:
        err_console.print(f"[red]No threat acceptance found with id {acceptance_id}.[/]")
        raise typer.Exit(code=1)

    console.print(f"[bold]Threat acceptance {a.id}[/] — {a.project_display_name}")
    console.print(f"Threat: {a.threat_ref} — {a.title}")
    console.print(f"Justification: {a.justification}")
    console.print(f"Accepted by: {a.accepted_by}")
    console.print(f"Status: {a.status}")
    console.print(f"Created: {a.created_at.split('T')[0]}    Expires: {a.expires_at or '-'}")


@accept_app.command(name="update")
def accept_update(
    acceptance_id: int,
    status: str | None = typer.Option(None, "--status", help="active or revoked."),
    expires_at: str | None = typer.Option(
        None, "--expires-at", help="Review-by date, YYYY-MM-DD.", callback=_validate_date
    ),
    justification: str | None = typer.Option(None, "--justification"),
) -> None:
    """Update a threat acceptance -- e.g. revoke it, or extend its review date."""
    fields: dict[str, object] = {}
    if status is not None:
        fields["status"] = status
    if expires_at is not None:
        fields["expires_at"] = expires_at
    if justification is not None:
        fields["justification"] = justification

    if not fields:
        err_console.print("[yellow]Nothing to update — pass at least one field.[/]")
        raise typer.Exit(code=1)

    with RunRepository() as repo:
        if repo.get_threat_acceptance(acceptance_id) is None:
            err_console.print(f"[red]No threat acceptance found with id {acceptance_id}.[/]")
            raise typer.Exit(code=1)
        repo.update_threat_acceptance(acceptance_id, **fields)
    console.print(f"Updated threat acceptance [bold]{acceptance_id}[/].")


@accept_app.command(name="delete")
def accept_delete(acceptance_id: int) -> None:
    """Delete a threat acceptance record."""
    with RunRepository() as repo:
        if repo.get_threat_acceptance(acceptance_id) is None:
            err_console.print(f"[red]No threat acceptance found with id {acceptance_id}.[/]")
            raise typer.Exit(code=1)
        repo.delete_threat_acceptance(acceptance_id)
    console.print(f"Deleted threat acceptance [bold]{acceptance_id}[/].")


ProfileProject = Annotated[str | None, typer.Option(
    "--project", "-p", help="Local directory or repository URL, as it was scanned. Defaults to the current directory.",
)]
ProfileOutput = Annotated[Path | None, typer.Option(
    "--output", "-o", help="Folder that holds the profile. Defaults to .secfoo in the project; required for a URL.",
)]


def _fresh_profile(repo: RunRepository, project: str | None, output: Path | None) -> tuple[dict, int | None, Path | None, Path]:
    """The project's profile built now, its id (None if never scanned), its
    checkout (None for a URL) and the folder the profile is kept in. Reading
    never registers a project."""
    resolved = resolve_target(project)
    if output is None and resolved.path is None:
        # Not the current directory: that is usually some other project.
        raise ProfileError("a repository URL has no folder of its own; say where to keep its profile with --output")
    folder = output or resolved.path / PROFILE_DIR
    project_id = repo.find_project_id(resolved.display_name)
    record = repo.get_project(project_id) if project_id is not None else None
    name = record.display_name if record else _project_display_name(resolved)
    return build_profile(repo, project_id=project_id, name=name, root=resolved.path), project_id, resolved.path, folder


@profile_app.command(name="build")
def profile_build(
    project: ProfileProject = None,
    output: ProfileOutput = None,
    force: Annotated[bool, typer.Option(
        "--force", help="Replace a saved profile that is unreadable, another project's, or built from records this store lacks.",
    )] = False,
) -> None:
    """Write .secfoo/security-profile.json (and .md) from what Secfoo already knows.

    Reads the local store only: no agent runs and nothing leaves the machine.
    The file names open weaknesses and where they are, so think before
    committing it to a public repository.
    """
    try:
        with RunRepository() as repo:
            profile, project_id, _, folder = _fresh_profile(repo, project, output)
            if not force:
                check_overwrite(repo, folder, profile, project_id=project_id, own_folder=output is None)
        changed = write_profile(folder, profile)
    except (ProfileError, TargetResolutionError) as exc:
        err_console.print(f"[red]Error:[/] {escape(str(exc))}")
        raise typer.Exit(code=1) from None
    console.print(f"{'Wrote' if changed else 'Already up to date:'} {escape(str(folder))}/security-profile.json and .md")
    sections = ("entry_points", "trust_boundaries", "threats", "weaknesses", "accepted_risks")
    console.print("  " + ", ".join(f"{name.replace('_', ' ')}: {len(profile[name])}" for name in sections))
    for item in profile["missing"]:
        fix = f" Run `{item['fix']}`." if item["fix"] else ""
        console.print(f"[yellow]Missing:[/] {escape(item['source'] + ': ' + item['reason'] + '.' + fix)}")


@profile_app.command(name="status")
def profile_status(
    project: ProfileProject = None,
    output: ProfileOutput = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
) -> None:
    """Say whether the profile is older than the code or the latest runs.

    Exit codes: 0 current, or unverified when the code or the runs can't be
    compared here; 1 no readable profile; 2 stale. Code is compared as
    committed, so uncommitted edits don't count.
    """
    try:
        with RunRepository() as repo:
            fresh, project_id, root, folder = _fresh_profile(repo, project, output)
            status = check_profile(repo, project_id=project_id, saved=load_profile(folder), fresh=fresh, root=root)
    except (ProfileError, TargetResolutionError) as exc:
        if json_output:
            typer.echo(json.dumps({"state": "error", "reasons": [str(exc)], "notes": [], "fix": None}, indent=2))
        else:
            err_console.print(f"[red]Error:[/] {escape(str(exc))}")
        raise typer.Exit(code=1) from None
    if json_output:
        typer.echo(json.dumps(asdict(status), indent=2))
    else:
        style = {"current": "green", "stale": "yellow"}.get(status.state, "cyan")
        console.print(f"Security profile: [{style}]{status.state}[/]")
        for line in [*(f"- {reason}" for reason in status.reasons), *(f"Note: {note}" for note in status.notes)]:
            console.print(f"  {escape(line)}")
        if status.fix:
            console.print(escape(status.fix))
    if status.state == "stale":
        raise typer.Exit(code=EXIT_GATE_FAILED)


@rules_app.callback()
def rules_main() -> None:
    """Keeps `generate` a subcommand: typer folds a lone command into its group."""


@rules_app.command(name="generate")
def rules_generate(
    project: Annotated[str | None, typer.Option("--project", "-p", help="Local directory. Defaults to the current directory.")] = None,
    target: Annotated[list[str] | None, typer.Option(
        "--target", "-t", help=f"Agent format, repeatable: {', '.join(TARGETS)}. Defaults to all.",
    )] = None,
    max_bytes: Annotated[int, typer.Option(
        "--max-bytes", min=MIN_MAX_BYTES, help="Size limit of the block in each file. The least important rules are left out first.",
    )] = DEFAULT_MAX_BYTES,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Print the changes as a diff and write nothing.")] = False,
    check: Annotated[bool, typer.Option("--check", help="Write nothing; exit 2 if a file is out of date with the profile.")] = False,
) -> None:
    """Write security rules for coding agents from .secfoo/security-profile.json.

    Only the block between the secfoo:begin and secfoo:end markers changes.
    The rules name open threats and where weaknesses were found, so think
    before committing them to a public repository.
    """
    unknown = sorted(set(target or ()) - set(TARGETS))
    if unknown:
        raise typer.BadParameter(f"unknown target {', '.join(unknown)}; choose from {', '.join(TARGETS)}")
    try:
        root = resolve_target(project).path
        if root is None:
            raise ProfileError("rules are written into a local checkout, not a repository URL")
        changes = plan_rules(root, targets=target or TARGETS, max_bytes=max_bytes)
        if not (dry_run or check):
            apply_changes(changes)
    except (ProfileError, TargetResolutionError) as exc:
        err_console.print(f"[red]Error:[/] {escape(str(exc))}")
        raise typer.Exit(code=1) from None
    for change in changes:
        name = change.path.relative_to(root).as_posix()
        if dry_run:
            lines = difflib.unified_diff(
                (change.old or "").splitlines(), (change.new or "").splitlines(),
                f"a/{name}" if change.old is not None else "/dev/null",
                f"b/{name}" if change.new is not None else "/dev/null", lineterm="",
            )
            typer.echo("\n".join(lines))
        else:
            verb = "Out of date:" if check else "Removed" if change.new is None else "Wrote"
            console.print(f"{verb} {escape(name)}")
    if not changes:
        err_console.print("Nothing to change: the instruction files match the profile. `secfoo profile build` says what it is missing.")
    if check and changes:
        err_console.print("Run `secfoo rules generate` and commit the result.")
        raise typer.Exit(code=EXIT_GATE_FAILED)


@cloud_app.command(name="login")
def cloud_login(
    api_key: str = typer.Option(..., "--api-key", help="Ingest-scoped key from your enterprise portal admin."),
    portal_url: str = typer.Option(
        cloud_module.DEFAULT_PORTAL_URL, "--portal-url",
        help="Must be https://app.secfoo.com. Other hosts are refused.",
    ),
) -> None:
    """Connect this machine to the secfoo enterprise portal.

    Validates the key against the portal, then writes it to
    ~/.secfoo/cloud.toml. Every future successful `secfoo run` on this
    machine is pushed to the portal automatically; nothing local changes
    -- `secfoo serve` keeps working exactly as before.
    """
    if cloud_module.key_kind(api_key) == "view":
        err_console.print(
            "[red]That key is scoped for 'view', not 'ingest'.[/] "
            "Use an ingest key for `secfoo cloud login` -- a view key is for logging into the portal in a browser."
        )
        raise typer.Exit(code=1)
    if cloud_module.key_kind(api_key) != "ingest":
        err_console.print(
            "[red]Login failed:[/] that key is not an ingest key (sfc_ingest_...). "
            "Sync to app.secfoo.com accepts an ingest key only."
        )
        raise typer.Exit(code=1)

    config = CloudConfig(api_key=api_key.strip(), portal_url=portal_url)
    try:
        info = cloud_module.whoami(config)
    except CloudError as exc:
        err_console.print(f"[red]Login failed:[/] {exc}")
        raise typer.Exit(code=1) from None

    if info.get("scope") != "ingest":
        err_console.print(
            f"[red]That key is scoped for {info.get('scope')!r}, not 'ingest'.[/] "
            "Use an ingest key for `secfoo cloud login` -- a view key is for logging into the portal in a browser."
        )
        raise typer.Exit(code=1)

    cloud_module.save_cloud_config(config)
    console.print(
        f"Connected to [bold]{info.get('tenant_display_name', info.get('tenant_slug'))}[/] at {portal_url}."
    )


@cloud_app.command(name="logout")
def cloud_logout() -> None:
    """Disconnect this machine from the enterprise portal (removes cloud.toml)."""
    if not CLOUD_CONFIG_PATH.exists():
        console.print("Not connected to a portal.")
        return
    cloud_module.delete_cloud_config()
    console.print("Disconnected. Local runs and secfoo serve are unaffected.")


@cloud_app.command(name="status")
def cloud_status() -> None:
    """Show portal connection status and how many local runs are unsynced."""
    config = cloud_module.load_cloud_config()
    if config is None:
        console.print("Not connected. Run [bold]secfoo cloud login --api-key <key>[/] to connect.")
        return

    with RunRepository() as repo:
        unsynced = repo.list_unsynced_runs(include_outcomes=True)
        grouped = repo.queued_sync_summary(include_outcomes=True)

    try:
        info = cloud_module.whoami(config)
    except CloudError as exc:
        err_console.print(f"[yellow]Connected to {config.portal_url}, but couldn't reach it just now:[/] {exc}")
        console.print(f"Unsynced local runs: {len(unsynced)}")
        for reason, count in grouped.items():
            console.print(f"  - {count}: {reason}")
        return

    console.print(f"Connected to [bold]{info.get('tenant_display_name', info.get('tenant_slug'))}[/] at {config.portal_url}.")
    console.print(f"Unsynced local runs: {len(unsynced)}")
    for reason, count in grouped.items():
        console.print(f"  - {count}: {reason}")


@cloud_app.command(name="sync")
def cloud_sync() -> None:
    """Push any local runs not yet synced to the portal."""
    config = cloud_module.load_cloud_config()
    if config is None:
        err_console.print("[yellow]Not connected.[/] Run [bold]secfoo cloud login --api-key <key>[/] first.")
        raise typer.Exit(code=1)

    with RunRepository() as repo:
        unsynced = repo.list_unsynced_runs()
        if not unsynced:
            console.print("Nothing to sync -- every local run is already synced.")
            return

        synced_count = 0
        for run in unsynced:
            try:
                cloud_module.sync_run(repo, run.run_uuid, config)
                synced_count += 1
            except CloudError as exc:
                err_console.print(f"[yellow]Failed to sync {run.run_uuid}:[/] {exc}")

    console.print(f"Synced {synced_count}/{len(unsynced)} run(s).")


def _memory_whoami_line(info: dict) -> str:
    plan = info.get("plan", "unknown")
    used, quota = info.get("used_today"), info.get("daily_quota")
    usage = f", {used}/{quota} lookups used today" if used is not None and quota is not None else ""
    return f"plan [bold]{plan}[/]{usage}"


@memory_app.command(name="signup")
def memory_signup(
    email: str | None = typer.Option(None, "--email", help="Where to send the one-time verification code."),
    code: str | None = typer.Option(
        None, "--code", help="The emailed code, for a non-interactive second step (skips sending a new one)."
    ),
    url: str = typer.Option(
        memory_module.DEFAULT_MEMORY_URL, "--url",
        help="secfoo-memory URL. Defaults to https://memory.secfoo.com. Must be https.",
    ),
) -> None:
    """Get a free secfoo-memory key (email verification) and save it.

    Once saved, every `secfoo run` with claude (or gemini/Cursor, after
    `secfoo mcp sync`) can look up known vulnerability patterns while it
    assesses. Only short, code-free descriptions are ever sent -- the
    service rejects anything that looks like source code.
    """
    if email is None:
        if not _is_interactive():
            err_console.print("[red]--email is required when not running in a terminal.[/]")
            raise typer.Exit(code=1)
        email = Prompt.ask("Email", console=console)
    email = email.strip()

    if code is None:
        try:
            memory_module.request_signup(email, url=url)
        except memory_module.MemoryServiceError as exc:
            err_console.print(f"[red]Signup failed:[/] {exc}")
            raise typer.Exit(code=1) from None
        if not _is_interactive():
            console.print(
                f"Verification code sent to {email}. Finish with: "
                f"[bold]secfoo memory signup --email {email} --code <code>[/]"
            )
            return
        code = Prompt.ask(f"Verification code sent to {email}", console=console)

    try:
        api_key = memory_module.verify_signup(email, code.strip(), url=url)
    except memory_module.MemoryServiceError as exc:
        err_console.print(f"[red]Verification failed:[/] {exc}")
        raise typer.Exit(code=1) from None

    memory_module.save_memory_config(memory_module.MemoryConfig(api_key=api_key, url=url))
    console.print(f"Saved your secfoo-memory key to {memory_module.MEMORY_CONFIG_PATH}.")
    console.print("Pattern lookups are now on for claude and api runs. Opt out per run with [bold]--no-memory[/].")


@memory_app.command(name="login")
def memory_login(
    api_key: str = typer.Option(..., "--api-key", help="A secfoo-memory key (free, team, or enterprise)."),
    url: str = typer.Option(
        memory_module.DEFAULT_MEMORY_URL, "--url",
        help="Override for a self-hosted enterprise memory service. Must be https.",
    ),
) -> None:
    """Save an existing secfoo-memory key after validating it."""
    config = memory_module.MemoryConfig(api_key=api_key.strip(), url=url)
    try:
        info = memory_module.whoami(config)
    except memory_module.MemoryServiceError as exc:
        err_console.print(f"[red]Login failed:[/] {exc}")
        raise typer.Exit(code=1) from None
    memory_module.save_memory_config(config)
    console.print(f"Connected to secfoo-memory at {url} -- {_memory_whoami_line(info)}.")


@memory_app.command(name="logout")
def memory_logout() -> None:
    """Remove the saved secfoo-memory key (runs go back to no pattern lookups)."""
    if not memory_module.MEMORY_CONFIG_PATH.exists():
        console.print("No secfoo-memory key saved.")
        return
    memory_module.delete_memory_config()
    console.print("Removed the secfoo-memory key. Runs no longer use pattern lookups.")


@memory_app.command(name="status")
def memory_status() -> None:
    """Show whether pattern lookups are on, and this key's plan/usage."""
    try:
        config = memory_module.load_memory_config()
    except memory_module.MemoryServiceError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None
    if config is None:
        console.print("Not set up. Run [bold]secfoo memory signup[/] for a free key.")
        return
    if memory_module.disabled_by_env():
        console.print(f"[yellow]Disabled by {memory_module.ENV_TOGGLE} in the environment.[/]")
    elif memory_module.memory_server(config) is None:
        console.print(f"[yellow]Disabled in {CONFIG_PATH}[/] ([memory] enabled = false).")
    else:
        console.print("Pattern lookups: [green]on[/] for claude and api (gemini/Cursor after `secfoo mcp sync`).")
    try:
        info = memory_module.whoami(config)
    except memory_module.MemoryServiceError as exc:
        err_console.print(f"[yellow]Key saved, but couldn't reach {config.url} just now:[/] {exc}")
        return
    console.print(f"Service {config.url} -- {_memory_whoami_line(info)}.")


class FindingsSkill(str, Enum):
    SAST = "sast"
    SCA = "sca-reachability"
    SECRET = "secret-scanning"  # nosec B105 -- a skill id, not a password


class FindingsStatus(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    ALL = "all"


class FindingsFormat(str, Enum):
    JSONL = "jsonl"
    SARIF = "sarif"
    GITLAB_SAST = "gitlab-sast"
    GITLAB_SECRET_DETECTION = "gitlab-secret-detection"


# GitLab report formats -> the report type findings_to_gitlab builds.
_GITLAB_REPORT_TYPES = {
    FindingsFormat.GITLAB_SAST: "sast",
    FindingsFormat.GITLAB_SECRET_DETECTION: "secret_detection",
}


# Lifecycle bookkeeping that means nothing outside this one SQLite file.
_EXPORT_DROP_COLUMNS = {"id", "project_id", "first_seen_run_id", "last_seen_run_id", "closed_in_run_id"}
_EXPORT_LOCATION_COLUMNS = {
    "location_file", "location_line", "locations", "code_region_hash", "reachability_evidence",
}


def _decoded_locations(value: object) -> list | None:
    """The stored `locations` JSON (#112) as a list, so JSONL carries a real
    array rather than a string; None when absent or unreadable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        sites = json.loads(value)
    except ValueError:
        return None
    return sites if isinstance(sites, list) else None


@findings_app.command(name="export")
def findings_export(
    skill: list[FindingsSkill] = typer.Option([], "--skill", "-s", help="Limit to these skills. Repeatable."),
    project: int | None = typer.Option(None, "--project", help="Limit to one project id."),
    status: FindingsStatus = typer.Option(FindingsStatus.OPEN, "--status", help="open, closed, or all."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the export here instead of stdout."),
    format: Annotated[FindingsFormat, typer.Option(
        "--format",
        help="Export format: jsonl, sarif, or GitLab's gitlab-sast (SAST findings) / "
             "gitlab-secret-detection (secret-scanning findings) report.",
    )] = FindingsFormat.JSONL,
    no_locations: bool = typer.Option(
        False, "--no-locations",
        help="Drop file paths, line numbers, code-region hashes and reachability evidence.",
    ),
    no_runtime: Annotated[bool, typer.Option(
        "--no-runtime", help="Don't attach runtime evidence (and don't fetch it from the server).",
    )] = False,
    runtime_priority: Annotated[bool, typer.Option(
        "--runtime-priority", help="SARIF: raise findings reached in production to level 'error'.",
    )] = False,
    baseline: Annotated[Path | None, typer.Option(
        "--baseline",
        help="Optional baseline JSON file; matching active findings get SARIF baselineState='unchanged' and JSONL baseline metadata.",
    )] = None,
) -> None:
    """Export structured findings (SAST, SCA, secret scanning) as JSONL, SARIF or a GitLab report.

    One record per finding, with its skill, severity, stack (language/
    framework) and code-free construct description -- the same shape for
    every skill, for feeding other tools. SCA findings carry their runtime
    evidence ("runtime"; in SARIF, properties.secfoo.runtime).
    """
    from secfoo.runtime.developer import RuntimeLookup

    active_baseline: dict = {}
    if baseline is not None:
        try:
            _, active_baseline, _ = load_baseline(baseline)
        except BaselineError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=2) from None

    records = []
    with RunRepository() as repo:
        rows = repo.list_structured_findings(
            skill_ids=[s.value for s in skill] or None,
            project_id=project,
            status=None if status is FindingsStatus.ALL else status.value,
        )
        lookup = RuntimeLookup(repo, enabled=not no_runtime)
        for skill_id, row in rows:
            runtime = lookup.for_finding(skill_id, row)
            record = {"skill_id": skill_id, "project": row.pop("display_name", None)}
            for column, value in row.items():
                if column in _EXPORT_DROP_COLUMNS or (no_locations and column in _EXPORT_LOCATION_COLUMNS):
                    continue
                if column == "locations":
                    value = _decoded_locations(value)
                record[column] = value
            if skill_id == "sca-reachability" and not no_runtime:
                record["runtime"] = runtime.as_sarif()
            fp = str(record.get("fingerprint") or "")
            if baseline is not None and fp in active_baseline:
                b_entry = active_baseline[fp]
                record["baseline"] = {"reason": b_entry.reason or "", "expires": b_entry.expires}
            records.append(record)
    for note in lookup.notes:
        err_console.print(f"[yellow]Note:[/] {note}")
    written = len(records)
    if format is FindingsFormat.SARIF:
        text = (
            json.dumps(
                findings_to_sarif(
                    records,
                    runtime_priority=runtime_priority,
                    baseline_active=baseline is not None,
                ),
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
    elif format in _GITLAB_REPORT_TYPES:
        report = findings_to_gitlab(
            records, report_type=_GITLAB_REPORT_TYPES[format], start_time=datetime.now(timezone.utc),
        )
        written = len(report["vulnerabilities"])
        if written < len(records):
            err_console.print(
                f"[yellow]Note:[/] left out {len(records) - written} finding(s) from other skills; "
                f"--format {format.value} carries only {GITLAB_REPORT_TYPES[report['scan']['type']][0]} findings."
            )
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    else:
        text = findings_to_jsonl(records)
    if output is None:
        sys.stdout.write(text)
        return
    output.write_text(text, encoding="utf-8")
    err_console.print(f"Wrote {written} finding(s) to {output}.")


EXIT_RUNTIME_REACHED = 4


def _finding_title(skill_id: str, row: dict) -> str:
    if skill_id == "sca-reachability":
        return f"{row.get('package')}@{row.get('version') or '?'}: {row.get('issue') or row.get('cve') or ''}".strip()
    return row.get("title") or row.get("secret_type") or skill_id


def _finding_rows(repo, *, skill, project, status, no_runtime):
    from secfoo.runtime.developer import RuntimeLookup, sort_key

    rows = repo.list_structured_findings(
        skill_ids=[s.value for s in skill] or None, project_id=project,
        status=None if status is FindingsStatus.ALL else status.value,
    )
    lookup = RuntimeLookup(repo, enabled=not no_runtime)
    items = [(skill_id, row, lookup.for_finding(skill_id, row)) for skill_id, row in rows]
    items.sort(key=lambda item: sort_key(item[1], item[2]))
    return items, lookup.notes


@findings_app.command(name="list")
def findings_list(
    skill: Annotated[list[FindingsSkill] | None, typer.Option("--skill", "-s", help="Limit to these skills.")] = None,
    project: Annotated[int | None, typer.Option("--project", help="Limit to one project id.")] = None,
    status: Annotated[FindingsStatus, typer.Option("--status", help="open, closed, or all.")] = FindingsStatus.OPEN,
    no_runtime: Annotated[bool, typer.Option("--no-runtime", help="Skip runtime evidence (no fetch).")] = False,
) -> None:
    """Findings with their runtime evidence, sorted by severity and then by what production saw.

    Runtime: Reached (route, hits) > Executed > Loaded > No runtime data >
    Not observed (always shown with its coverage). Fetched from the server
    your `secfoo cloud login` key belongs to, and cached for offline use.
    """
    with RunRepository() as repo:
        items, notes = _finding_rows(repo, skill=skill or [], project=project, status=status, no_runtime=no_runtime)
    table = Table(show_header=True, header_style="bold")
    for column in ("fingerprint", "skill", "project", "severity", "finding", "runtime"):
        table.add_column(column, overflow="fold")
    for skill_id, row, runtime in items:
        table.add_row(row["fingerprint"][:10], skill_id, escape(row.get("display_name") or ""), row.get("severity") or "",
                      escape(_finding_title(skill_id, row)), "-" if no_runtime else escape(runtime.summary))
    console.print(table)
    for note in notes:
        err_console.print(f"[yellow]Note:[/] {note}")


@findings_app.command(name="show")
def findings_show(
    fingerprint: Annotated[str, typer.Argument(help="Fingerprint (or its first characters) from `findings list`.")],
    no_runtime: Annotated[bool, typer.Option("--no-runtime", help="Skip runtime evidence (no fetch).")] = False,
) -> None:
    """One finding in full, with its runtime evidence and a remediation hint."""
    from secfoo.runtime.developer import remediation_hint

    with RunRepository() as repo:
        items, notes = _finding_rows(repo, skill=[], project=None, status=FindingsStatus.ALL, no_runtime=no_runtime)
    matches = [item for item in items if item[1]["fingerprint"].startswith(fingerprint)]
    if len(matches) != 1:
        err_console.print(f"[red]Error:[/] {len(matches)} findings match {fingerprint!r}; give more characters.")
        raise typer.Exit(code=1)
    skill_id, row, runtime = matches[0]
    console.print(f"[bold]{escape(_finding_title(skill_id, row))}[/]  ({skill_id}, {row.get('severity')}, {row.get('status')})")
    console.print(f"Project: {escape(row.get('display_name') or '')}   Fingerprint: {row['fingerprint']}")
    for label, key in (("Location", "location_file"), ("Reachability", "reachability"), ("Fixed in", "fixed_in"),
                       ("Recommendation", "recommendation")):
        if row.get(key):
            console.print(f"{label}: {escape(row[key])}")
    if not no_runtime:
        console.print(f"Runtime: {escape(runtime.summary)}" + (f"  [dim](from {runtime.source})[/]" if runtime.source != "none" else ""))
        for route in runtime.routes:
            console.print(f"  {escape(route['route'])}  {route.get('auth') or ''}  {route['count']:,} hit(s)")
        if runtime.loaded_versions:
            console.print(f"  loaded: {', '.join(runtime.loaded_versions)}" + ("  (version drift)" if runtime.version_drift else ""))
        hint = remediation_hint(row, runtime)
        if hint:
            console.print(f"[bold]Fix first:[/] {escape(hint)}")
    for note in notes:
        err_console.print(f"[yellow]Note:[/] {note}")


@findings_app.command(name="check")
def findings_check(
    fail_on: Annotated[str, typer.Option(
        "--fail-on", help="reached[:<severity>] or executed[:<severity>], e.g. reached:high.",
    )],
    project: Annotated[int | None, typer.Option("--project", help="Limit to one project id.")] = None,
) -> None:
    """CI gate: exit 4 when an open finding at that severity or worse is reached in production.

    Off unless you run it. With no runtime data (no sensor, no key, offline
    without a cache) nothing is reached and the gate passes.
    """
    from secfoo.runtime.developer import parse_gate, trips_gate

    try:
        gate = parse_gate(fail_on)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None
    with RunRepository() as repo:
        items, notes = _finding_rows(repo, skill=[FindingsSkill.SCA], project=project, status=FindingsStatus.OPEN,
                                     no_runtime=False)
    tripped = [(row, runtime) for skill_id, row, runtime in items if trips_gate(gate, row, runtime)]
    for note in notes:
        err_console.print(f"[yellow]Note:[/] {note}")
    if not tripped:
        console.print(f"Runtime gate ({fail_on}): pass, no open finding matches.")
        return
    console.print(f"[red]Runtime gate ({fail_on}): {len(tripped)} open finding(s) reached in production:[/]")
    for row, runtime in tripped:
        console.print(f"  {row['fingerprint'][:10]}  {row.get('severity')}  {escape(_finding_title('sca-reachability', row))}"
                      f"  -- {escape(runtime.summary)}")
    raise typer.Exit(code=EXIT_RUNTIME_REACHED)


@baseline_app.command(name="write")
def findings_baseline_write(
    path: Annotated[Path, typer.Argument(help="Destination baseline JSON path (e.g. .secfoo/baseline.json).")],
    reason: Annotated[str | None, typer.Option("--reason", help="Optional reason applied to recorded entries.")] = None,
    expires: Annotated[str | None, typer.Option("--expires", help="Optional expiry date (YYYY-MM-DD).")] = None,
    skill: Annotated[list[FindingsSkill] | None, typer.Option("--skill", "-s", help="Limit to these skills.")] = None,
    project: Annotated[int | None, typer.Option("--project", help="Limit to one project id.")] = None,
) -> None:
    """Write every currently open finding to a JSON baseline file."""
    with RunRepository() as repo:
        open_items = repo.list_findings_for_baseline(
            skill_ids=[s.value for s in skill] or None if skill else None,
            project_id=project,
            status="open",
        )
    try:
        baseline = write_baseline(path, open_items, reason=reason, expires=expires)
    except BaselineError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None
    console.print(f"Wrote {len(baseline.entries)} open finding(s) to {path}.")


@baseline_app.command(name="check")
def findings_baseline_check(
    path: Annotated[Path, typer.Argument(help="Baseline JSON file to check against current finding status.")],
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON report.")] = False,
) -> None:
    """Report baseline entries whose finding is now closed or expired so the file can be pruned."""
    try:
        baseline, _, _ = load_baseline(path)
    except BaselineError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None

    with RunRepository() as repo:
        all_items = repo.list_findings_for_baseline(status=None)
    summary = check_baseline(baseline, all_items)
    if json_output:
        print(json.dumps(summary, indent=2))
        return
    console.print(
        f"Baseline {path}: {summary['total']} total, {summary['active']} active, "
        f"{len(summary['stale_closed'])} closed/missing (prunable), {len(summary['expired'])} expired."
    )
    if summary["stale_closed"]:
        console.print("[yellow]Prunable (closed/missing findings):[/]")
        for item in summary["stale_closed"]:
            console.print(f"  {item['fingerprint'][:12]}  {item['skill']}  {item['severity']}  {escape(item['title'])}")
    if summary["expired"]:
        console.print("[yellow]Expired entries:[/]")
        for item in summary["expired"]:
            console.print(
                f"  {item['fingerprint'][:12]}  {item['skill']}  {item['severity']}  "
                f"{escape(item['title'])} (expired {item['expires']})"
            )


@runtime_app.command(name="ingest")
def runtime_ingest(
    events: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="NDJSON event file.")
    ],
    project: str = typer.Option(..., "--project", help="Project id, name, or path/URL it was scanned as."),
) -> None:
    """Store runtime evidence (session / load / hit lines) against a project's SCA findings.

    Malformed lines and hits for unknown findings are skipped and listed;
    the rest of the file is still stored. Ingesting the same file again
    updates rows rather than double-counting. Exits 1 if any line was skipped.
    """
    from secfoo.runtime.evidence import ingest_file

    with RunRepository() as repo:
        project_id = repo.resolve_project_ref(project)
        if project_id is None:
            err_console.print(
                f"[red]Error:[/] no single project matches {project!r}. "
                "Use the project id from `secfoo list`, its name, or the path/URL it was scanned as."
            )
            raise typer.Exit(code=1)
        report = ingest_file(repo.connection, project_id, events)
    console.print(
        f"Stored {report.sessions} session(s), {report.loads} package load(s), "
        f"{report.hits} hit(s) from {events}."
    )
    if report.unknown_fingerprints:
        err_console.print(
            f"[yellow]Warning:[/] {len(report.unknown_fingerprints)} finding fingerprint(s) aren't SCA findings "
            "of this project, so their hits were skipped. Was the watchlist built for another project?"
        )
    for number, reason in report.skipped[:20]:
        err_console.print(f"  line {number}: {reason}")
    if len(report.skipped) > 20:
        err_console.print(f"  ... and {len(report.skipped) - 20} more skipped line(s)")
    if report.skipped:
        raise typer.Exit(code=1)


@runtime_app.command(name="import-coverage")
def runtime_import_coverage(
    coverage: Annotated[Path, typer.Argument(
        exists=True, help="coverage.py JSON report, or a V8 coverage folder/file (NODE_V8_COVERAGE).",
    )],
    watchlist: Annotated[Path, typer.Option(
        "--watchlist", exists=True, dir_okay=False, help="From `secfoo runtime watchlist`.",
    )],
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write events here instead of stdout.")] = None,
) -> None:
    """Turn coverage from tests or staging into runtime evidence (no sensor needed).

    Then: secfoo runtime ingest events.ndjson --project <name>
    """
    from secfoo.runtime.coverage_import import (
        CoverageImportError,
        load_coverage,
        to_events,
    )

    try:
        cov = load_coverage(coverage)
        events, notes = to_events(cov, json.loads(watchlist.read_text(encoding="utf-8")))
    except (CoverageImportError, OSError, json.JSONDecodeError) as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    text = "".join(json.dumps(e) + "\n" for e in events)
    if output is None:
        sys.stdout.write(text)
    else:
        output.write_text(text, encoding="utf-8")
    for note in notes:
        err_console.print(f"[yellow]Note:[/] {note}")
    hits = sum(1 for e in events if e["type"] == "hit")
    err_console.print(f"{cov.language} coverage: {hits} watched symbol(s) executed" + (f". Wrote {output}." if output else "."))


class InventoryFormat(str, Enum):
    TABLE = "table"
    JSON = "json"
    CYCLONEDX = "cyclonedx"


@runtime_app.command(name="inventory")
def runtime_inventory(
    project: Annotated[str, typer.Option("--project", help="Project id, name, or path/URL it was scanned as.")],
    app_name: Annotated[str | None, typer.Option("--app", help="Only this app (SECFOO_APP).")] = None,
    env: Annotated[str | None, typer.Option("--env", help="Only this environment (SECFOO_ENV).")] = None,
    format: Annotated[InventoryFormat, typer.Option("--format")] = InventoryFormat.TABLE,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    baseline_hours: Annotated[float, typer.Option(
        "--baseline-hours", help="Packages first seen after this long into an app's observation are flagged new.",
    )] = 24.0,
) -> None:
    """What production actually loads, compared with the scan: version drift,
    unscanned dependencies, packages new in production, and vulnerable packages
    never loaded. --format cyclonedx writes a runtime SBOM."""
    from secfoo.runtime.inventory import analyze, cyclonedx

    with RunRepository() as repo:
        project_id = repo.resolve_project_ref(project)
        if project_id is None:
            err_console.print(f"[red]Error:[/] no single project matches {project!r}.")
            raise typer.Exit(code=1)
        identifier = repo.get_project(project_id).identifier
        report = analyze(repo, project_id, app=app_name, env=env, baseline_hours=baseline_hours)
    if format is InventoryFormat.CYCLONEDX:
        text = json.dumps(cyclonedx(report, project=identifier, app=app_name, env=env), indent=2) + "\n"
    elif format is InventoryFormat.JSON:
        text = json.dumps({
            "packages": [{"ecosystem": p.ecosystem, "package": p.package, "version": p.version, "status": p.status,
                          "scanned_versions": p.scanned_versions, "advisories": p.advisories, "new": p.new,
                          "apps": sorted(p.apps), "first_seen": p.first_seen} for p in report.packages],
            "not_loaded": report.not_loaded, "observed_hours": round(report.observed_hours, 2),
            "raised": report.raised,
        }, indent=2) + "\n"
    else:
        table = Table(show_header=True, header_style="bold")
        for column in ("package", "version", "status", "advisories", "apps"):
            table.add_column(column, overflow="fold")
        for p in report.packages:
            status = p.status + (" (scanned " + ", ".join(p.scanned_versions) + ")" if p.status == "drift" else "")
            table.add_row(p.package, p.version, status + (" · new" if p.new else ""), ", ".join(p.advisories) or "-",
                          ", ".join(sorted(p.apps)))
        console.print(table)
        if report.not_loaded:
            console.print(f"Not loaded in {report.observed_hours:.1f}h of observation (not proof of unreachability): "
                          + ", ".join(f"{f['package']}@{f['version']}" for f in report.not_loaded))
        if report.raised:
            console.print(f"[bold]{len(report.raised)} runtime finding(s):[/] "
                          + ", ".join(f"{r['kind']} {r['package']}@{r['version']} {r['advisory']}" for r in report.raised))
        return
    if output is None:
        sys.stdout.write(text)
    else:
        output.write_text(text, encoding="utf-8")
        err_console.print(f"Wrote {output}.")


@runtime_app.command(name="recheck")
def runtime_recheck(
    project: Annotated[str | None, typer.Option("--project", help="One project (default: all with runtime data).")] = None,
) -> None:
    """Ask OSV about every package version running right now; a new advisory raises a finding with no new scan."""
    from secfoo.osv import OsvError
    from secfoo.runtime.inventory import recheck

    with RunRepository() as repo:
        project_id = None
        if project is not None:
            project_id = repo.resolve_project_ref(project)
            if project_id is None:
                err_console.print(f"[red]Error:[/] no single project matches {project!r}.")
                raise typer.Exit(code=1)
        try:
            raised = recheck(repo, project_id=project_id)
        except OsvError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=1) from None
    if not raised:
        console.print("No advisories against running versions beyond what the scans already report.")
        return
    for r in raised:
        console.print(f"[red]{r['kind']}[/] {r['package']}@{r['version']} {r['advisory']}  running in {', '.join(r['apps'])}")


@runtime_app.command(name="watchlist")
def runtime_watchlist(
    project: Annotated[str, typer.Option("--project", help="Project id, name, or path/URL it was scanned as.")],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the watchlist here instead of stdout.")
    ] = None,
    ghsa: Annotated[bool, typer.Option(
        "--ghsa",
        help="Also ask the GitHub advisory API for vulnerable functions when OSV has none "
        "(unauthenticated, rate-limited; stops at the first limit).",
    )] = False,
) -> None:
    """Build the vulnerable-function watchlist runtime probes use, from the project's open SCA findings.

    Symbols come from the OSV records already cached by SCA runs (no network
    by default). Findings with no known symbols are kept at package granularity.
    """
    from secfoo.runtime.watchlist import build_watchlist, fetch_github_advisory

    with RunRepository() as repo:
        project_id = repo.resolve_project_ref(project)
        if project_id is None:
            err_console.print(
                f"[red]Error:[/] no single project matches {project!r}. "
                "Use the project id from `secfoo list`, its name, or the path/URL it was scanned as."
            )
            raise typer.Exit(code=1)
        document, notes = build_watchlist(repo, project_id, github_fetch=fetch_github_advisory if ghsa else None)
    text = json.dumps(document, indent=2) + "\n"
    for note in notes:
        err_console.print(f"[yellow]Note:[/] {note}")
    entries = document["entries"]
    symbol_entries = sum(1 for e in entries if e["granularity"] == "symbol")
    if output is None:
        sys.stdout.write(text)
    else:
        output.write_text(text, encoding="utf-8")
    err_console.print(
        f"{len(entries)} watchlist entr{'y' if len(entries) == 1 else 'ies'}: {symbol_entries} with symbols, "
        f"{len(entries) - symbol_entries} at package granularity" + (f". Wrote {output}." if output else ".")
    )
SKILL_TEMPLATE = """\
---
# Lowercase kebab-case, unique across built-in and custom skills.
id: {skill_id}
name: {name}
short_name: {short_name}
description: One sentence on what this review checks.
version: 1
# generic (own report) or a built-in id whose report format and findings
# dashboard to reuse: sast, sca-reachability, secret-scanning, ...
output: generic
# Optional sidebar group, e.g. Compliance.
category:
---

Describe the review you want, as you would brief a senior reviewer. Name the
specific risks to look for, where they tend to hide in this kind of codebase,
and what a good finding looks like.

secfoo adds its own safety rules, the target, depth guidance and the required
report format around these instructions, so don't restate them here.
"""


def _skill_source_label(skill) -> str:
    if skill.source == "pack":
        return skill.origin or "pack"
    if skill.source == "url":
        return f"url: {skill.origin}"
    return {"builtin": "built-in", "user": "user", "path": "path", "file": "file"}.get(skill.source, skill.source)


@skills_app.command(name="list")
def skills_list() -> None:
    """Every skill secfoo can run: built-in and custom, with where each one comes from."""
    from secfoo.skills.loader import load_problems, user_skill_dirs

    table = Table(show_header=True, header_style="bold")
    for column in ("id", "name", "version", "source", "output"):
        table.add_column(column)
    for skill in sorted(load_all_skills().values(), key=lambda s: (not s.is_builtin, s.id)):
        source = _skill_source_label(skill)
        if not skill.is_builtin and skill.path:
            source = f"{source}: {skill.path}"
        table.add_row(skill.id, skill.name, str(skill.version), source, skill.output_type)
    console.print(table)
    folders = ", ".join(str(folder) for folder, _ in user_skill_dirs())
    console.print(f"[dim]Custom skills are read from: {folders}[/]")
    for problem in load_problems():
        err_console.print(f"[yellow]Warning:[/] {problem}")


@skills_app.command(name="new")
def skills_new(
    skill_id: Annotated[str, typer.Argument(help="Id for the new skill, e.g. graphql-review.")],
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Scaffold ~/.secfoo/skills/<id>.md from a commented template."""
    from secfoo.config import STORE_DIR
    from secfoo.skills.loader import ID_RE, builtin_skills

    if not ID_RE.match(skill_id):
        err_console.print(f"[red]Error:[/] {skill_id!r} must be lowercase kebab-case, e.g. graphql-review.")
        raise typer.Exit(code=1)
    if skill_id in builtin_skills():
        err_console.print(f"[red]Error:[/] {skill_id!r} is a built-in skill id; pick another.")
        raise typer.Exit(code=1)
    path = STORE_DIR / "skills" / f"{skill_id}.md"
    if path.exists() and not force:
        err_console.print(f"[red]Error:[/] {path} already exists (use --force to overwrite).")
        raise typer.Exit(code=1)
    path.parent.mkdir(parents=True, exist_ok=True)
    words = skill_id.replace("-", " ")
    path.write_text(
        SKILL_TEMPLATE.format(skill_id=skill_id, name=words.title(), short_name=words.title()[:24]),
        encoding="utf-8",
    )
    console.print(f"Created {path}. Edit it, then `secfoo skills validate {path}` and `secfoo run --skill {skill_id}`.")


@skills_app.command(name="validate")
def skills_validate(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="Skill files or folders. Defaults to every configured custom skill folder."),
    ] = None,
) -> None:
    """Check custom skill files: frontmatter, ids, output type. Exits 1 on any problem (for CI)."""
    from secfoo.skills.loader import user_skill_dirs, validate_files

    targets = list(paths) if paths else [folder for folder, _ in user_skill_dirs() if folder.is_dir()]
    valid, problems = validate_files(targets)
    for skill in valid:
        console.print(f"[green]ok[/]  {skill.id}  ({skill.path})")
    for problem in problems:
        err_console.print(f"[red]error[/] {problem}")
    console.print(f"{len(valid)} valid, {len(problems)} problem(s).")
    if problems:
        raise typer.Exit(code=1)


@skills_app.command(name="show")
def skills_show(
    skill_id: Annotated[str, typer.Argument(help="Skill id (see `secfoo skills list`).")],
    target: Annotated[
        Path | None, typer.Option("--target", help="Local folder to render the prompt for. Defaults to cwd.")
    ] = None,
    depth: Annotated[DepthId, typer.Option("--depth", "-d")] = DepthId.QUICK,
) -> None:
    """Print the full prompt the agent would receive for a skill, without running it."""
    from secfoo.skills.loader import load_skill
    from secfoo.skills.renderer import TargetContext, render_prompt

    try:
        skill = load_skill(skill_id)
    except SkillLoadError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    workdir = (target or Path.cwd()).resolve()
    context = TargetContext(kind="local", local_path=workdir, display_source=str(workdir))
    sys.stdout.write(render_prompt(skill, context, depth=depth.value) + "\n")


@skills_app.command(name="install")
def skills_install(
    url: Annotated[str | None, typer.Argument(help="Git URL of the skill pack. Omit with --from-lock.")] = None,
    ref: Annotated[str | None, typer.Option(
        "--ref", help="Tag, branch or commit to check out. Defaults to the repo's default branch.",
    )] = None,
    name: Annotated[str | None, typer.Option(
        "--name", help="Name to install under (~/.secfoo/skills/packs/<name>). Defaults to a name derived from the URL.",
    )] = None,
    from_lock: Annotated[bool, typer.Option(
        "--from-lock",
        help="Install every pack recorded in packs.lock at its pinned commit, reproducing the set -- for CI.",
    )] = False,
) -> None:
    """Install a shared skill pack (a git repo of *.md skills) so everyone -- and CI -- can run the same ones.

    \b
    secfoo skills install https://github.com/acme/appsec-skills
    secfoo skills install https://github.com/acme/appsec-skills --ref v3
    secfoo skills install --from-lock
    """
    from secfoo.skills.packs import PackError, install_from_lock, install_pack

    if from_lock:
        if url is not None:
            err_console.print("[red]Error:[/] --from-lock installs every pack already in packs.lock; pass no URL.")
            raise typer.Exit(code=1)
        try:
            packs = install_from_lock()
        except PackError as exc:
            err_console.print(f"[red]Error:[/] {exc}")
            raise typer.Exit(code=1) from None
        for pack in packs:
            console.print(f"[green]ok[/]  {pack.name} @ {pack.commit[:12]}  ({pack.path})")
        console.print(f"{len(packs)} pack(s) installed from packs.lock.")
        return
    if url is None:
        err_console.print("[red]Error:[/] pass a git URL to install, or --from-lock to reproduce packs.lock.")
        raise typer.Exit(code=1)
    try:
        pack = install_pack(url, ref=ref, name=name)
    except PackError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Installed {pack.name} @ {pack.commit[:12]} -> {pack.path}")
    console.print(f"Run `secfoo skills list` to see its skills, or `secfoo skills update {pack.name}` later.")


@skills_app.command(name="update")
def skills_update_pack(
    name: Annotated[str | None, typer.Argument(help="Pack to update. Omit to update every installed pack.")] = None,
) -> None:
    """Fetch and move an installed pack to the newest commit on its pinned ref."""
    from secfoo.skills.packs import PackError, update_all_packs, update_pack

    try:
        updated = update_all_packs() if name is None else [update_pack(name)]
    except PackError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    if not updated:
        console.print("No packs installed.")
        return
    for pack in updated:
        console.print(f"[green]ok[/]  {pack.name} @ {pack.commit[:12]}")


@skills_app.command(name="remove")
def skills_remove_pack(name: Annotated[str, typer.Argument(help="Pack to remove.")]) -> None:
    """Remove an installed skill pack."""
    from secfoo.skills.packs import PackError, remove_pack

    try:
        remove_pack(name)
    except PackError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Removed {name}.")


sensor_app = typer.Typer(name="sensor", help="Runtime sensor tools: the probe conformance kit (#73).")
app.add_typer(sensor_app, name="sensor")


@sensor_app.command(
    name="conformance",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def sensor_conformance(
    ctx: typer.Context,
    symbol: Annotated[str, typer.Option(
        "--symbol", help="Watched symbol the sample app calls, in the #52 notation for its ecosystem.",
    )] = "secfoo.runtime.conformance.vulnerable.parse",
    ecosystem: Annotated[str, typer.Option("--ecosystem", help="OSV ecosystem of --symbol.")] = "PyPI",
    max_call_overhead_us: Annotated[float, typer.Option(
        "--max-call-overhead-us", help="Allowed extra microseconds per watched call (#51 budget: 1 ms p99 per request).",
    )] = 50.0,
    max_startup_seconds: Annotated[float, typer.Option(
        "--max-startup-seconds", help="Allowed one-time probe start-up plus exit work.",
    )] = 5.0,
) -> None:
    """Check a runtime probe against the #73 contract: secfoo sensor conformance -- <command that starts the sample app>

    The command must start the sample app with the probe loaded (see
    docs/RUNTIME_PROTOCOL.md). For the reference Python probe:
    secfoo sensor conformance -- python -m secfoo.sensor -m secfoo.runtime.conformance.sample_app
    """
    from secfoo.runtime.conformance.kit import run_kit

    command = list(ctx.args)
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        err_console.print("[red]Error:[/] give the sample app's start command after --")
        raise typer.Exit(code=2)
    results = run_kit(command, symbol=symbol, ecosystem=ecosystem, max_call_overhead_us=max_call_overhead_us,
                      max_startup_seconds=max_startup_seconds)
    for result in results:
        mark = "[green]PASS[/]" if result.passed else "[red]FAIL[/]"
        console.print(f"{mark} {result.name:<10} {result.detail}")
    failed = [r.name for r in results if not r.passed]
    console.print(f"{len(results) - len(failed)}/{len(results)} checks passed.")
    if failed:
        raise typer.Exit(code=1)


@sensor_app.command(name="run")
def sensor_run(
    listen: Annotated[list[str] | None, typer.Option(
        "--listen", help="Listener URI (tcp://127.0.0.1:7461, unix:///path, npipe:////./pipe/...). Repeatable.",
    )] = None,
    watchlist_out: Annotated[Path, typer.Option("--watchlist-out", help="Where to write polled watchlist JSON.")] = Path("secfoo-watchlist.json"),
    flush_interval: Annotated[float, typer.Option("--flush-interval", min=0.1, help="Seconds between event batch flushes.")] = 5.0,
    heartbeat_interval: Annotated[float, typer.Option("--heartbeat-interval", min=1.0, help="Seconds between heartbeats.")] = 30.0,
    watchlist_poll_interval: Annotated[float, typer.Option("--watchlist-poll-interval", min=1.0, help="Seconds between ETag watchlist polls.")] = 300.0,
    max_spool_mb: Annotated[int, typer.Option("--max-spool", min=1, help="Max disk spool size in MB before dropping oldest batches.")] = 50,
    spool_dir: Annotated[Path, typer.Option("--spool-dir", help="Directory for offline spool batches.")] = Path(".secfoo-spool"),
    status_file: Annotated[Path, typer.Option("--status-file", help="Path for liveness status JSON.")] = Path(".secfoo-sensor-status.json"),
    inspect_binary: Annotated[list[Path] | None, typer.Option("--inspect-binary", help="Compiled Go/Rust binary to inspect out-of-process.")] = None,
) -> None:
    """Run the standalone runtime sensor sidecar/daemon (#67). Refuses to start without key, server, and project."""
    import asyncio

    from secfoo.runtime.client import SensorConfigError, load_sensor_config
    from secfoo.runtime.sensor_daemon import (
        DEFAULT_TCP_ADDR,
        SensorDaemon,
        SensorDaemonError,
    )

    try:
        cfg = load_sensor_config()
    except SensorConfigError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None

    try:
        daemon = SensorDaemon(
            config=cfg,
            listen_uris=list(listen) if listen else [DEFAULT_TCP_ADDR],
            watchlist_out=watchlist_out,
            spool_dir=spool_dir,
            status_file=status_file,
            flush_interval=flush_interval,
            heartbeat_interval=heartbeat_interval,
            watchlist_poll_interval=watchlist_poll_interval,
            max_spool_bytes=max_spool_mb * 1024 * 1024,
            inspect_binaries=list(inspect_binary or ()),
        )
    except SensorDaemonError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None

    console.print(f"secfoo sensor listening on {', '.join(daemon.listen_uris)} -> {cfg.server}")
    try:
        asyncio.run(daemon.run())
    except KeyboardInterrupt:
        # Graceful exit on Ctrl+C / SIGINT.
        console.print("secfoo sensor stopped.")


@sensor_app.command(name="status")
def sensor_status(
    status_file: Annotated[Path, typer.Option("--status-file", help="Path to sensor liveness status JSON.")] = Path(".secfoo-sensor-status.json"),
    as_json: Annotated[bool, typer.Option("--json", help="Print raw status JSON.")] = False,
) -> None:
    """Liveness probe for the standalone runtime sensor (`secfoo sensor run`)."""
    import json as json_mod

    if not status_file.is_file():
        err_console.print(f"[red]Error:[/] sensor status file not found ({status_file}). Is `secfoo sensor run` running?")
        raise typer.Exit(code=1)
    try:
        data = json_mod.loads(status_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Error:[/] unreadable status file: {exc}")
        raise typer.Exit(code=1) from None

    if as_json:
        console.print(json_mod.dumps(data, indent=2))
    else:
        state = "[green]running[/]" if data.get("running") else "[yellow]stopped[/]"
        console.print(
            f"Sensor {data.get('sensor_id')}: {state} | listeners={data.get('listeners')} | "
            f"clients={data.get('active_clients', 0)} | forwarded={data.get('total_forwarded', 0)} | "
            f"spool_bytes={data.get('spool_bytes', 0)} | dropped={data.get('dropped_events', 0)}"
        )
    if not data.get("running"):
        raise typer.Exit(code=1)


@sensor_app.command(name="install")
def sensor_install(
    listen: Annotated[list[str] | None, typer.Option("--listen", help="Listener URI to embed in the service unit.")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", help="Directory to write the service manifest.")] = Path(".secfoo-service"),
    target_os: Annotated[str | None, typer.Option("--os", help="Override target OS (linux, darwin, win32).")] = None,
) -> None:
    """Explicitly generate a systemd unit, launchd plist, or Windows Service installer script (#67)."""
    from secfoo.runtime.sensor_daemon import (
        DEFAULT_TCP_ADDR,
        SensorDaemonError,
        parse_listen_uri,
        render_service_manifest,
    )

    uris = list(listen) if listen else [DEFAULT_TCP_ADDR]
    try:
        for uri in uris:
            parse_listen_uri(uri)
    except SensorDaemonError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None

    filename, content = render_service_manifest(listen_uris=uris, target_os=target_os)
    output_dir.mkdir(parents=True, exist_ok=True)
    dest = output_dir / filename
    dest.write_text(content, encoding="utf-8")
    console.print(f"Wrote service manifest to {dest}")


@sensor_app.command(name="manifest")
def sensor_manifest(
    platform: Annotated[str, typer.Option("--platform", help="kubernetes, ecs, cloud-run, compose, or systemd.")],
    project: Annotated[str, typer.Option("--project", help="Project identifier as `secfoo run` recorded it.")],
    app_name: Annotated[str, typer.Option("--app", help="Logical service/application name.")],
    env_name: Annotated[str, typer.Option("--env", help="Deployment environment (e.g. prod, staging).")] = "prod",
    server: Annotated[str, typer.Option("--server", help="Secfoo server URL.")] = "https://app.secfoo.com",
) -> None:
    """Print an opt-in sidecar / service deployment snippet for your platform (#71)."""
    from secfoo.sensor.manifest import generate_manifest

    try:
        rendered = generate_manifest(
            platform=platform,
            project=project,
            app=app_name,
            env=env_name,
            server=server,
        )
    except ValueError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from None
    typer.echo(rendered, nl=False)


@app.command(name="hook")
def hook_cmd(
    recipe: Annotated[str, typer.Argument(help="Automation recipe id (e.g. commit-guard).")],
    host: Annotated[str, typer.Option("--host", help="Host AI tool name (claude, cursor, copilot, gemini, ...).")] = "claude",
    agent: Annotated[str | None, typer.Option("--agent", "-a", help="Override agent adapter (defaults to recipe or config default).")] = None,
) -> None:
    """Single tested hook entrypoint for AI coding tools (#242)."""
    import sys

    from secfoo.automations.engine import execute_hook
    from secfoo.automations.recipes import DEFAULT_USER_RECIPES_DIR

    stdin_text = sys.stdin.read() if not sys.stdin.isatty() else ""
    stdout_text, exit_code, warning = execute_hook(
        recipe,
        declared_host=host,
        stdin_text=stdin_text,
        agent_override=agent,
        user_recipes_dir=DEFAULT_USER_RECIPES_DIR,
    )
    if warning:
        err_console.print(f"[yellow]Warning:[/] {warning}")
    if stdout_text:
        # Exit code 2 is the "block" signal for Claude-style hosts (Claude Code,
        # Devin, Droid, Kiro), which read the reason from stderr, not stdout.
        stream = sys.stderr if exit_code == 2 else sys.stdout
        stream.write(stdout_text + "\n")
    raise typer.Exit(code=exit_code)


automations_app = typer.Typer(name="automations", help="Manage Secfoo hook recipes for AI coding tools (#242).")
app.add_typer(automations_app, name="automations")


@automations_app.command(name="list")
def automations_list() -> None:
    """List built-in and user automation recipes."""
    from secfoo.automations.recipes import load_recipes

    for recipe in load_recipes().values():
        events = escape(f"[{', '.join(recipe.events)}]")
        console.print(f"[bold]{escape(recipe.id)}[/] (v{recipe.version}) {events} - {escape(recipe.description)}")


@automations_app.command(name="enable")
def automations_enable(
    recipe: Annotated[str, typer.Argument(help="Recipe id to enable.")],
    host: Annotated[str, typer.Option("--host", help="Target AI tool host.")] = "claude",
    project_dir: Annotated[Path, typer.Option("--project-dir", help="Project root containing host config.")] = Path("."),
    scope: Annotated[str, typer.Option("--scope", help="Config scope: project, local, or user.")] = "project",
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Preview without modifying files.")] = False,
) -> None:
    """Enable an automation recipe for a host tool (idempotent)."""
    from secfoo.automations.manager import enable_recipe
    from secfoo.automations.recipes import DEFAULT_USER_RECIPES_DIR

    try:
        res = enable_recipe(
            recipe,
            host=host,
            project_dir=project_dir,
            scope=scope,
            dry_run=dry_run,
            user_recipes_dir=DEFAULT_USER_RECIPES_DIR,
        )
    except ValueError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"{res.action}: {res.recipe_id} for {res.host} ({res.config_path})")
    if res.note:
        console.print(res.note)


@automations_app.command(name="disable")
def automations_disable(
    recipe: Annotated[str, typer.Argument(help="Recipe id to disable.")],
    host: Annotated[str, typer.Option("--host", help="Target AI tool host.")] = "claude",
    project_dir: Annotated[Path, typer.Option("--project-dir", help="Project root containing host config.")] = Path("."),
    scope: Annotated[str, typer.Option("--scope", help="Config scope: project, local, or user.")] = "project",
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Preview without modifying files.")] = False,
) -> None:
    """Disable an automation recipe for a host tool (idempotent)."""
    from secfoo.automations.manager import disable_recipe

    try:
        res = disable_recipe(recipe, host=host, project_dir=project_dir, scope=scope, dry_run=dry_run)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"{res.action}: {res.recipe_id} for {res.host} ({res.config_path})")


@automations_app.command(name="status")
def automations_status(
    project_dir: Annotated[Path, typer.Option("--project-dir", help="Project root to inspect.")] = Path("."),
) -> None:
    """Show enabled secfoo hook automations in this project."""
    from secfoo.automations.manager import status_automations

    entries = status_automations(project_dir)
    if not entries:
        console.print("No secfoo automations enabled.")
        return
    for item in entries:
        console.print(f"{item['host']}  {item['recipe']}  {item['event']}  {item['path']}", markup=False)


@automations_app.command(name="doctor")
def automations_doctor(
    project_dir: Annotated[Path, typer.Option("--project-dir", help="Project root to validate.")] = Path("."),
    tool: Annotated[str | None, typer.Option("--tool", help="Limit diagnostics to a single host tool.")] = None,
) -> None:
    """Validate host hook configuration files."""
    from secfoo.automations.manager import doctor_automations

    issues = doctor_automations(project_dir, tool=tool)
    if issues:
        for issue in issues:
            err_console.print(f"[red]Error:[/] {issue}")
        raise typer.Exit(code=1)
    console.print("All automation configs look healthy.")


_SITECUSTOMIZE = """\
# Written by `secfoo instrument` (#55): starts the secfoo runtime probe in
# every Python process of the wrapped command. Inert unless SECFOO_SENSOR=1.
try:
    import secfoo.sensor as _secfoo_sensor
    _secfoo_sensor.start_from_env()
except Exception:  # never break the app's interpreter start-up
    pass
"""


@app.command(
    name="instrument",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def instrument(
    ctx: typer.Context,
    watchlist: Annotated[Path | None, typer.Option(
        "--watchlist", exists=True, dir_okay=False, help="Watchlist from `secfoo runtime watchlist`.",
    )] = None,
    output: Annotated[Path | None, typer.Option(
        "--output", "-o",
        help="Write events here ({pid} is replaced per process). Ignored when SECFOO_SENSOR_ADDR is set.",
    )] = None,
    flush_interval: Annotated[float, typer.Option("--flush-interval", min=0.05)] = 10.0,
) -> None:
    """Run a Python command with the secfoo runtime probe: secfoo instrument -o events.ndjson -- python app.py

    The probe starts in every Python process the command launches (workers
    included), records which watched vulnerable functions run, and writes
    #53 events. Then: `secfoo runtime ingest events.ndjson --project <p>`.
    """
    import subprocess  # nosec B404 -- runs the user's own command, as given
    import tempfile

    import secfoo

    command = list(ctx.args)
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        err_console.print("[red]Error:[/] give the command to run after --, e.g. -- python app.py")
        raise typer.Exit(code=2)
    env = dict(os.environ)
    if output is None and not env.get("SECFOO_SENSOR_ADDR") and not env.get("SECFOO_EVENTS_OUT"):
        err_console.print("[red]Error:[/] pass -o events.ndjson (or set SECFOO_SENSOR_ADDR) so events go somewhere.")
        raise typer.Exit(code=2)
    with tempfile.TemporaryDirectory(prefix="secfoo-instrument-") as hook_dir:
        Path(hook_dir, "sitecustomize.py").write_text(_SITECUSTOMIZE, encoding="utf-8")
        package_root = str(Path(secfoo.__file__).resolve().parent.parent)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (hook_dir, package_root, env.get("PYTHONPATH", "")) if p)
        env["SECFOO_SENSOR"] = "1"
        env["SECFOO_FLUSH_INTERVAL"] = str(flush_interval)
        if watchlist is not None:
            env["SECFOO_WATCHLIST"] = str(watchlist.resolve())
        if output is not None:
            env["SECFOO_EVENTS_OUT"] = str(output.resolve())
        result = subprocess.run(command, env=env, check=False)  # nosec B603 -- the user's command
    raise typer.Exit(code=result.returncode)


MERMAID_CDN_URL = "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"


@vendor_app.command(name="mermaid")
def vendor_mermaid(
    force: bool = typer.Option(False, "--force", help="Re-download even if already present."),
) -> None:
    """Download Mermaid so architecture diagrams render in the dashboard.

    Not bundled by default because it's ~3.5MB -- an order of magnitude
    larger than the rest of secfoo. Without it, diagrams still appear in
    reports as readable Mermaid source; this just renders them visually.
    The file is fetched once and served locally afterwards, so the
    dashboard never calls out to a third party while you read a report.
    """
    import urllib.error
    import urllib.request

    from secfoo.web.app import MERMAID_BUNDLE, VENDOR_DIR

    if MERMAID_BUNDLE.is_file() and not force:
        console.print(f"Already present: {MERMAID_BUNDLE}. Use --force to re-download.")
        return

    url = MERMAID_CDN_URL
    console.print(f"Downloading {url} ...")
    try:
        with urllib.request.urlopen(url, timeout=60) as response:  # nosec B310 -- pinned https CDN URL for mermaid bundle
            payload = response.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        err_console.print(f"[red]Download failed:[/] {exc}")
        err_console.print(
            "If this machine has no outbound access, fetch the file elsewhere and copy it to:\n"
            f"  {MERMAID_BUNDLE}"
        )
        raise typer.Exit(code=1) from None

    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    MERMAID_BUNDLE.write_bytes(payload)
    console.print(f"Wrote {MERMAID_BUNDLE} ({len(payload) / 1_000_000:.1f} MB).")
    console.print("Diagrams will now render in [bold]secfoo serve[/] (restart it if it's running).")


@config_app.command(name="init")
def config_init(
    force: bool = typer.Option(False, "--force", help="Overwrite an existing config.toml."),
) -> None:
    """Write a starter ~/.secfoo/config.toml (defaults + an MCP server example)."""
    if CONFIG_PATH.exists() and not force:
        err_console.print(f"[yellow]{CONFIG_PATH} already exists.[/] Use --force to overwrite it.")
        raise typer.Exit(code=1)
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(CONFIG_EXAMPLE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    console.print(f"Wrote {CONFIG_PATH}. Edit it, then run [bold]secfoo mcp list[/] to confirm.")


@config_app.command(name="set")
def config_set(
    key: str = typer.Argument(..., help="Dotted key path, e.g. agents.claude.model or skills.sast.model."),
    value: str = typer.Argument(..., help="Value to set."),
) -> None:
    """Set a single value in ~/.secfoo/config.toml without overwriting other settings."""
    try:
        path = set_config_value(key, value)
    except ConfigError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    console.print(f"Set [bold]{key}[/] = {value!r} in {path}.")


@config_app.command(name="get")
def config_get(
    key: str = typer.Argument(..., help="Dotted key path, e.g. agents.claude.model."),
) -> None:
    """Read a single value from ~/.secfoo/config.toml."""
    try:
        value = get_config_value(key)
    except ConfigError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None
    if value is None:
        err_console.print(f"[yellow]{key} is not set in {CONFIG_PATH}.[/]")
        raise typer.Exit(code=1)
    console.print(str(value))


@mcp_app.command(name="list")
def mcp_list() -> None:
    """Show MCP servers configured in ~/.secfoo/config.toml."""
    try:
        cfg = load_config()
    except ConfigError as exc:
        err_console.print(f"[red]Error in {CONFIG_PATH}:[/] {exc}")
        raise typer.Exit(code=1) from None

    servers = mcp_module.effective_servers(cfg.mcp_servers)
    if not servers:
        console.print(f"No MCP servers configured. Add a [[mcp_servers]] entry to {CONFIG_PATH}.")
        return

    user_names = {server.name for server in cfg.mcp_servers}
    table = Table(title="Configured MCP servers")
    table.add_column("Name")
    table.add_column("Target")
    table.add_column("Transport")
    table.add_column("Source")
    for server in servers:
        source = "config.toml" if server.name in user_names else "secfoo memory (default)"
        table.add_row(server.name, server.url or server.command or "", server.transport, source)
    console.print(table)
    console.print(
        "\n[bold]claude[/] picks these up automatically on every run (--mcp-config, "
        "scoped to that run only).\nFor [bold]gemini[/], [bold]agent[/] (Cursor) or [bold]codex[/], run "
        "[bold]secfoo mcp sync --agent <agent>[/] once to register them persistently."
    )


@mcp_app.command(name="sync")
def mcp_sync(
    agent: AgentId | None = typer.Option(
        None,
        "--agent",
        "-a",
        help="Which agent's MCP config to update. If omitted, syncs all installed sync-supported agents.",
    ),
) -> None:
    """Register configured MCP servers persistently into gemini, Cursor, Codex, OpenCode, Droid, or Devin config.
    claude and copilot don't need this -- they load ~/.secfoo/config.toml automatically on every run.
    Other agents are not yet supported for automated sync.

    Existing same-named servers are preserved and skipped to prevent overwriting user edits.
    To update credentials after rotating keys (e.g. secfoo-memory), remove the server entry
    from the agent's config, then run sync again.
    """
    try:
        cfg = load_config()
    except ConfigError as exc:
        err_console.print(f"[red]Error in {CONFIG_PATH}:[/] {exc}")
        raise typer.Exit(code=1) from None

    servers = mcp_module.effective_servers(cfg.mcp_servers)
    if not servers:
        console.print(f"No MCP servers configured in {CONFIG_PATH} -- nothing to sync.")
        return

    if agent is None:
        targets = [
            aid for aid in sorted(mcp_module.SYNC_SUPPORTED_AGENTS)
            if get_adapter(aid).is_available()
        ]
        if not targets:
            console.print("[yellow]No sync-supported agent CLIs are installed on PATH.[/]")
            return
        any_failed = False
        for aid in targets:
            console.print(f"\n[bold]Syncing {aid}...[/]")
            results = mcp_module.sync(aid, servers)
            for result in results:
                style = "green" if result.ok else "red"
                console.print(
                    f"  [{style}]{'ok' if result.ok else 'failed'}[/] {result.server_name}: {result.message}"
                )
                if not result.ok:
                    any_failed = True
        if any_failed:
            raise typer.Exit(code=1)
        return

    if agent.value in ("claude", "copilot"):
        console.print(f"[yellow]{agent.value} doesn't need syncing[/] -- it loads MCP servers automatically on every run.")
        return

    try:
        results = mcp_module.sync(agent.value, servers)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=1) from None

    any_failed = False
    for result in results:
        style = "green" if result.ok else "red"
        console.print(f"  [{style}]{'ok' if result.ok else 'failed'}[/] {result.server_name}: {result.message}")
        if not result.ok:
            any_failed = True
    if any_failed:
        raise typer.Exit(code=1)


@mcp_app.command(name="serve")
def mcp_serve(
    root: list[Path] | None = typer.Option(
        None,
        "--root",
        "-r",
        help="Workspace root directory allowed for local targets (defaults to host MCP roots or CWD).",
    ),
) -> None:
    """Run Secfoo's stdio MCP server for Claude Code, Claude Desktop, and Cursor."""
    from secfoo.mcp_server import serve

    serve(allowed_roots=root)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
