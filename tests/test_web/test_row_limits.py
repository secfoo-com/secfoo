"""Guard for the 10-row rule (#389): no table or list in the dashboard
renders more than 10 rows, and no data table grows past 10 data columns.

One database, big enough to overflow every widget, is seeded once. The
dashboard is then crawled from `/` by following its own links, one example
per route shape, and every page is checked.

Routes that still break the rule are listed in NOT_CAPPED_YET and expected to
fail. Remove a route from that list when its page is fixed. The marks are not
strict, so a fix can also land without touching this file.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

import pytest
from fastapi.testclient import TestClient

from secfoo.report import sca as sca_report
from secfoo.report.architecture import CCM_DOMAINS
from secfoo.report.responsible_ai import DIMENSIONS
from secfoo.runner import update_structured_findings
from secfoo.runtime.evidence import ingest_events
from secfoo.skills import loader
from secfoo.storage.repository import RunRepository
from secfoo.web import sca_dashboard
from secfoo.web.app import create_app
from secfoo.web.pagination import PAGE_SIZE

PROJECTS = 60
AI_SYSTEMS = 15
VENDORS = 15
AGENTS = 15
CWES = 30
ECOSYSTEMS = (
    "Python", "Node.js", "Java", "Go", "Rust", "Ruby", "PHP", ".NET", "Alpine", "Debian",
    "Swift", "Dart", "Elixir", "Haskell", "Conan",
)
ROUTES_SEEN = 55
CUSTOM_SKILL = "api-hygiene"
EXTRA_SKILLS = 2  # no runs; they push the one-row-per-skill tables past 10
# A time series with its own cap (newest 20 runs), not a list to page through.
ALLOWED_HEADINGS = ("Findings trend",)
UNREVIEWED = 12  # projects with no threat model or architecture review
SESSION = "8f8a1c2e-0000-4000-8000-000000000001"


# --- Reports -----------------------------------------------------------------


def _table(section: str, header: str, rows: list[str]) -> str:
    columns = header.count("|") - 1
    return "\n".join([f"## {section}", "", header, "|" + "---|" * columns, *rows, ""])


def _severity(n: int) -> str:
    return ("Critical", "High", "Medium", "Low")[n % 4]


def _sast_report(p: int) -> str:
    rows = [
        f"| F{i} | Injection {p}-{i} | {_severity(i)} | CWE-{(p * 4 + i) % CWES + 1} | A03:2021 "
        f"| AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | `app/m{i}.py:{p + 1}` | Confirmed |"
        for i in range(1, 5)
    ]
    header = "| ID | Finding | Severity | CWE | OWASP | CVSS Vector | Location | Verdict |"
    return "# SAST Report\n\n" + _table("3. Findings Register", header, rows)


def _sca_report(p: int) -> str:
    # D1 is the same in every project, so its detail page lists them all.
    packages = [("shared-lib", "Python"), *((f"pkg-{p}-{i}", ECOSYSTEMS[(p + i) % len(ECOSYSTEMS)]) for i in range(2, 5))]
    inventory = [f"| {name} | 1.0.0 | Direct | {eco} | manifest |" for name, eco in packages]
    risks = [
        f"| D{i} | {name} | 1.0.0 | Remote code execution | High | Reachable | 2.0.0 |"
        for i, (name, _) in enumerate(packages, 1)
    ]
    return "\n".join(
        [
            "# SCA Report\n",
            _table("2. Dependency Inventory", "| Package | Version | Direct/Transitive | Ecosystem | Source manifest |", inventory),
            _table("4. Risk Register", "| ID | Package | Version | Issue | Severity | Reachability | Fixed in |", risks),
        ]
    )


def _secret_report(p: int) -> str:
    rows = [f"| S{i} | API key {i} | `deploy/p{p}-{i}.yml:14` | config | Looks live | {_severity(i)} |" for i in range(1, 5)]
    return "# Secret Scanning Report\n\n" + _table(
        "3. Findings Register", "| ID | Secret type | Location | Source | Validity | Severity |", rows
    )


def _threat_report(p: int) -> str:
    entry_points = [f"| E{i} | Entry {i} | HTTP | GET /modeled/{i} | B1 |" for i in range(1, 31)]
    threats = [
        f"| T{i} | Threat {p}-{i} | Archetype {(p * 8 + i) % 30} | Process | B1 | T | High "
        f"| {'Gap' if i <= 5 else 'Accepted'} | none |"
        for i in range(1, 9)
    ]
    if p == 0:
        threats += [f"| T{i} | Extra threat {i} | Archetype {i} | Process | B1 | S | Medium | Gap | none |" for i in range(9, 30)]
    assumptions = [f"| A{i} | Assumption {p}-{i} | Falsified | seen in code |" for i in range(1, 5)]
    return "\n".join(
        [
            "# Threat Modeling Report\n\n**Model depth:** Full\n",
            _table("2. Scope & Assets", "| ID | Entry point | Interface | Route / pattern | Boundary |", entry_points),
            _table("3. Trust Boundaries & Data Flow", "| ID | Boundary | What crosses it |", ["| B1 | Internet -> API | HTTPS |"]),
            _table("4. Assumptions", "| ID | Assumption | Validity | Note |", assumptions),
            _table(
                "8. Threat Register",
                "| ID | Threat | Archetype | Asset Class | Boundary | STRIDE | Severity | Disposition | Test Reference |",
                threats,
            ),
        ]
    )


def _ccm_table(domains: list[tuple[str, str]]) -> str:
    rows = [f"| {name} | {code} | Partial | evidence |" for code, name in domains]
    return _table("8. CCM Domain Conformance", "| Domain | Code | Conformance | Evidence |", rows)


def _architecture_report(p: int) -> str:
    rows = [
        f"| A{i} | Weakness {i} | High | Category {(p + i) % 25} | Standard {(p + i) % 25} | Confirmed |" for i in range(1, 5)
    ]
    ccm = _ccm_table(CCM_DOMAINS[:6])  # leaves 11 domains uncovered
    register = _table("9. Findings Register", "| ID | Finding | Severity | Category | Standard | Verdict |", rows)
    return f"# Security Architecture Review Report\n\n{ccm}\n{register}\n**Design verdict:** Sound with conditions\n"


def _vendor_report() -> str:
    rows = [f"| V{i} | Vendor gap {i} | High | IAM | soc2.pdf |" for i in range(1, 5)]
    return "# Third-Party Risk Assessment Report\n\n" + _ccm_table(CCM_DOMAINS) + "\n" + _table(
        "4. Findings", "| ID | Finding | Severity | CCM Domain | Evidence |", rows
    )


def _generic_report() -> str:
    rows = [f"| F{i} | Problem {i} | {'High' if i % 2 else 'Medium'} | CWE-{i} | Confirmed |" for i in range(1, 5)]
    return "# Report\n\n" + _table("Findings Register", "| ID | Finding | Severity | CWE | Verdict |", rows)


# --- Seed --------------------------------------------------------------------


class _Seeder:
    def __init__(self, repo: RunRepository, reports_dir: Path) -> None:
        self.repo = repo
        self.reports_dir = reports_dir
        self.run_total = 0

    def run(self, skill_id: str, project_id: int, assessment_id: int, report: str, **complete) -> str:
        n = self.run_total
        self.run_total += 1
        run_uuid = self.repo.create_run(
            project_id=project_id, assessment_id=assessment_id, skill_id=skill_id, skill_name=skill_id,
            agent_id=f"agent-{n % AGENTS}", model=f"model-{n % AGENTS}", confluence_urls=[],
        )
        path = self.reports_dir / f"{run_uuid}.md"
        path.write_text(report, encoding="utf-8")
        self.repo.complete_run(
            run_uuid, status="success", exit_code=0, duration_seconds=1.0, report_path=str(path), prompt_path=None,
            stderr_excerpt=None, high_count=2, medium_count=2, input_tokens=100, output_tokens=10, cost_usd=0.5,
            **complete,
        )
        update_structured_findings(
            self.repo, skill_id=skill_id, project_id=project_id, run_id=self.repo.get_run(run_uuid).id, report_text=report
        )
        return run_uuid


def _seed_runtime(repo: RunRepository, project_id: int) -> None:
    now = datetime.now(timezone.utc)
    fingerprints = [row["fingerprint"] for row in sca_report.findings_with_fingerprints(_sca_report(0))]
    started = (now - timedelta(hours=2)).isoformat()
    events = [
        {
            "type": "session", "id": SESSION, "language": "python", "runtime": "3.12.4", "source": "sensor",
            "app": "api", "env": "prod", "started_at": started, "ended_at": now.isoformat(),
            "app_functions_total": 200, "app_functions_executed": 50,
        }
    ]
    for i in range(1, ROUTES_SEEN + 1):
        # The first 25 routes match an entry point in the threat model, the rest are drift.
        route = f"GET /modeled/{i}" if i <= 25 else f"POST /unmodeled/{i}"
        events.append(
            {
                "type": "hit", "session": SESSION, "finding_fingerprint": fingerprints[i % len(fingerprints)],
                "symbol": f"lib.func_{i}", "route": route, "auth": "anonymous", "count": i, "last_seen": now.isoformat(),
            }
        )
        events.append(
            {
                "type": "load", "session": SESSION, "ecosystem": "PyPI", "package": f"loaded-{i}", "version": "1.0.0",
                "first_seen": now.isoformat(),
            }
        )
    report = ingest_events(repo.connection, project_id, [json.dumps(event) for event in events])
    assert not report.skipped, report.skipped
    for i in range(15):
        repo.connection.execute(
            "INSERT INTO runtime_sensors "
            "(project_id, sensor_id, version, app, env, instances, dropped_total, first_seen_at, last_heartbeat_at) "
            "VALUES (?, ?, '0.4.0', ?, 'prod', 1, 0, ?, ?)",
            (project_id, f"sensor-{i}", f"app-{i}", started, now.isoformat()),
        )
        repo.connection.execute(
            "INSERT INTO runtime_findings "
            "(project_id, kind, ecosystem, package, version, advisory, first_seen_at, last_seen_at) "
            "VALUES (?, 'unscanned', 'PyPI', ?, '1.0.0', ?, ?, ?)",
            (project_id, f"loaded-{i}", f"GHSA-{i}", started, now.isoformat()),
        )
    repo.connection.commit()


def _seed(repo: RunRepository, reports_dir: Path) -> list[str]:
    """Fill the database and return the URLs of the fullest detail pages."""
    seeder = _Seeder(repo, reports_dir)
    # Hundreds of small commits: skip the fsync, nothing here has to survive a crash.
    repo.connection.execute("PRAGMA synchronous = OFF")
    today = datetime.now(timezone.utc).date()
    full_pages: list[str] = []
    for p in range(PROJECTS):
        name = f"acme/service-{p}"
        project_id = repo.upsert_project(f"https://github.com/{name}", name, "github")
        assessment_id = repo.create_assessment(project_id=project_id, assessment_type="internal")
        for _ in range(1 + p % 2):
            repo.create_assessment(project_id=project_id, assessment_type="internal", status="completed")

        seeder.run("sast", project_id, assessment_id, _sast_report(p))
        seeder.run("sca-reachability", project_id, assessment_id, _sca_report(p))
        seeder.run("secret-scanning", project_id, assessment_id, _secret_report(p))
        if p < PROJECTS - UNREVIEWED:
            seeder.run("security-architecture-review", project_id, assessment_id, _architecture_report(p))
            threat_run = seeder.run("threat-modeling", project_id, assessment_id, _threat_report(p))
        for skill_id in ("deployment-readiness", "prompt-review", CUSTOM_SKILL):
            seeder.run(skill_id, project_id, assessment_id, _generic_report())

        if p < AI_SYSTEMS:
            seeder.run(
                "responsible-ai-compliance", project_id, assessment_id, "# Responsible AI Compliance Report\n",
                overall_rating="medium",
                rai_dimensions=[
                    {
                        "dimension": dimension, "status": "missing", "finding_ids": ["F1"], "stakes_tier": "high",
                        "profile": {"models": [f"code-model-{i}" for i in range(12)], "providers": ["Acme"], "stakes_tier": "high"},
                    }
                    for dimension in DIMENSIONS
                ],
                rai_findings=[
                    {
                        "finding_ref": f"F{i}", "title": f"Gap {i}", "severity": "Medium", "stakes": "high",
                        "dimension": dimension, "framework": f"Framework {(p + i) % 20}",
                    }
                    for i, dimension in enumerate(DIMENSIONS, 1)
                ],
            )
            attachment_id = repo.add_attachment(
                assessment_id=assessment_id, file_path="bom.json", original_name="bom.json", attachment_kind="ai_bom"
            )
            repo.add_ai_bom_items(attachment_id, [{"kind": "model", "name": f"bom-model-{i}"} for i in range(12)])
        if p < VENDORS:
            vendor_id = repo.create_assessment(project_id=project_id, assessment_type="third_party")
            seeder.run("third-party-risk-assessment", project_id, vendor_id, _vendor_report())
            repo.create_post_build_finding(project_id=project_id, title=f"Missed {p}", discovered_at=today.isoformat())
            repo.create_threat_acceptance(
                project_id=project_id, threat_ref=f"T9{p}", title=f"Accepted {p}", justification="ok", accepted_by="ana"
            )
            repo.create_exception(
                project_id=project_id, title=f"Exception {p}", justification="ok", granted_by="ana",
                expires_at=(today - timedelta(days=p)).isoformat(),
            )
        if p == 0:
            repo.replace_context_sources(threat_run, [(f"docs/{i}.md", "file", True, "") for i in range(25)])
            for i in range(12):
                repo.add_attachment(
                    assessment_id=assessment_id, file_path=f"f{i}.pdf", original_name=f"f{i}.pdf", attachment_kind="other"
                )
            for _ in range(5):
                seeder.run("prompt-review", project_id, assessment_id, _generic_report())
            _seed_runtime(repo, project_id)
            shared = next(v for v in sca_dashboard.build(repo).vulnerabilities if v.package == "shared-lib")
            full_pages = [
                f"/projects/{project_id}",
                f"/assessments/{assessment_id}",
                f"/runs/{threat_run}",
                f"/activities/sca-reachability/vulnerabilities/{shared.key}",
            ]
    return full_pages


# --- Reading a page ----------------------------------------------------------


@dataclass
class _Widget:
    unit: str
    heading: str
    size: int = 0
    rows: list[str] = field(default_factory=list)  # text of each table row


@dataclass
class _Element:
    tag: str
    widget: _Widget | None = None
    bars: _Widget | None = None  # bar chart whose rows are direct children
    cells: int = 0
    collects_text: bool = False
    text: list[str] = field(default_factory=list)


class _Page(HTMLParser):
    """The links and widgets of one page. Only <main> counts, which leaves
    out the sidebar and the command palette. A widget is a table body, a
    list, or a bar chart (a run of `_BARS` elements)."""

    _VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"})
    _HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5"})
    _BARS = frozenset({"severity-bar", "conformance-bar", "coverage-item"})

    def __init__(self, html: str) -> None:
        super().__init__()
        self.links: list[str] = []
        self.widgets: list[_Widget] = []
        self._stack: list[_Element] = []
        self._heading = "(no heading)"
        self.feed(html)
        self.close()

    def _enclosing(self, *tags: str) -> _Element | None:
        return next((element for element in reversed(self._stack) if element.tag in tags), None)

    def _widget(self, unit: str) -> _Widget:
        widget = _Widget(unit, self._heading)
        self.widgets.append(widget)
        return widget

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        self.links += [value for name in ("href", "data-href") if (value := attributes.get(name))]
        if tag in self._VOID:
            return
        element = _Element(tag, collects_text=tag in self._HEADINGS or tag == "tr")
        if self._enclosing("main"):
            parent = self._stack[-1]
            if tag in ("ul", "ol"):
                element.widget = self._widget("items")
            elif tag == "tbody":
                element.widget = self._widget("rows")
            elif tag == "table":
                element.widget = self._widget("data columns")
            elif (tag == "li" and parent.tag in ("ul", "ol")) or (tag == "tr" and parent.tag == "tbody"):
                parent.widget.size += 1
            elif tag in ("td", "th"):
                row, table = self._enclosing("tr"), self._enclosing("table")
                row.cells += int(attributes.get("colspan") or 1)
                # The first column labels the row, so it isn't a data column.
                table.widget.size = max(table.widget.size, row.cells - 1)
            elif self._BARS & set((attributes.get("class") or "").split()):
                parent.bars = parent.bars or self._widget("bars")
                parent.bars.size += 1
                element.collects_text = True
        self._stack.append(element)

    def handle_endtag(self, tag: str) -> None:
        while self._stack:
            element = self._stack.pop()
            text = " ".join("".join(element.text).split())
            if element.tag in self._HEADINGS:
                self._heading = text
            elif element.tag == "tr" and (body := self._enclosing("tbody")) is not None:
                body.widget.rows.append(text)
            elif element.collects_text and text.startswith("Other") and self._stack[-1].bars:
                self._stack[-1].bars.size -= 1  # "top 10 plus Other (n)" is within the rule (#395)
            if element.tag == tag:
                break

    def handle_data(self, data: str) -> None:
        if self._enclosing("details"):  # the (i) tip next to a heading
            return
        if (element := next((e for e in reversed(self._stack) if e.collects_text), None)) is not None:
            element.text.append(data)

    def over_the_limit(self) -> list[str]:
        return [
            f"{w.heading}: {w.size} {w.unit}"
            for w in self.widgets
            if w.size > PAGE_SIZE and not w.heading.startswith(ALLOWED_HEADINGS)
        ]

    def table_rows(self) -> list[list[str]]:
        return [w.rows for w in self.widgets if w.unit == "rows"]


# --- Crawl -------------------------------------------------------------------

_PLACEHOLDERS = (
    (re.compile(r"[0-9]+"), "{id}"),
    (re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "{uuid}"),
    (re.compile(r"[0-9a-f]{12,}"), "{hash}"),
    (re.compile(r"extra-skill-[0-9]+"), "{unused custom skill}"),
)


def _shape(path: str) -> str:
    """`/runs/3f2a...` -> `/runs/{uuid}`, so one example per route is fetched."""
    segments = path.split("/")
    for index, segment in enumerate(segments):
        segments[index] = next((name for regex, name in _PLACEHOLDERS if regex.fullmatch(segment)), segment)
    return "/".join(segments)


@dataclass
class _Site:
    client: TestClient
    pages: dict[str, list[tuple[str, _Page]]]  # route shape -> (url, page)


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    home = tmp_path_factory.mktemp("row-limits")
    with pytest.MonkeyPatch.context() as patch:
        # The per-test isolation in conftest.py starts after a module fixture,
        # so the same settings are repeated here for the seed and the crawl.
        patch.setattr("secfoo.config.STORE_DIR", home)
        patch.setattr("secfoo.settings.CONFIG_PATH", home / "config.toml")
        patch.setattr("secfoo.web.security.EXTRA_ALLOWED_HOSTS", {"testserver"})
        patch.setattr("secfoo.storage.repository.DB_PATH", home / "db.sqlite")
        patch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
        patch.setattr("secfoo.web.routes.runs.STORE_DIR", home)
        patch.setattr("secfoo.web.sca_dashboard.osv.enrich_lookups", lambda repo, keys, **kwargs: False)
        # The agent's own report is a document, not a dashboard widget.
        patch.setattr("secfoo.web.routes.runs.render_report_html", lambda text: "<p>report</p>")
        (home / "skills").mkdir()
        for skill_id in (CUSTOM_SKILL, *(f"extra-skill-{i}" for i in range(EXTRA_SKILLS))):
            (home / "skills" / f"{skill_id}.md").write_text(
                f"---\nid: {skill_id}\nname: {skill_id}\ndescription: Custom skill\nversion: 1\n---\n\nInspect target.\n",
                encoding="utf-8",
            )
        loader._reset_for_tests()
        with RunRepository() as repo:
            full_pages = _seed(repo, home)
        client = TestClient(create_app())
        yield _Site(client, _crawl(client, ["/", "/?spend=model", *full_pages]))
    loader._reset_for_tests()


def _crawl(client: TestClient, start: list[str]) -> dict[str, list[tuple[str, _Page]]]:
    pages: dict[str, list[tuple[str, _Page]]] = {}
    queue = deque(start)
    seen = {_shape(urlsplit(url).path) for url in start}
    while queue:
        url = queue.popleft()
        response = client.get(url)
        assert response.status_code == 200, f"{url} returned {response.status_code}"
        if not response.headers["content-type"].startswith("text/html"):
            continue
        page = _Page(response.text)
        pages.setdefault(_shape(urlsplit(url).path), []).append((url, page))
        for link in page.links:
            target = urlsplit(urljoin(url, link))
            shape = _shape(target.path)
            if target.netloc or target.path.startswith("/static/") or shape in seen:
                continue
            seen.add(shape)
            queue.append(target.path)
    return pages


# Routes that still break the rule, with the issue that fixes each one.
NOT_CAPPED_YET = {
    "/": 392,
    "/activities/api-hygiene": 400,
    "/activities/deployment-readiness": 400,
    "/activities/prompt-review": 400,
    "/activities/responsible-ai-compliance": 400,
    "/activities/responsible-ai-compliance/dimensions": 400,
    "/activities/sast": 395,
    "/activities/security-architecture-review": 399,
    "/activities/security-architecture-review/standards": 399,
    "/activities/third-party-risk-assessment": 399,
    "/activities/threat-modeling": 398,
    "/activities/threat-modeling/accepted": 398,
    "/activities/threat-modeling/assumptions": 398,
    "/activities/threat-modeling/post-build": 398,
    "/assessments": 393,
    "/assessments/{id}": 393,
    "/projects/{id}": 394,
    "/projects/{id}/runtime": 394,
    "/responsible-ai": 400,
    "/third-party": 400,
}


def _problems(site: _Site, route: str) -> set[str]:
    return {f"{route} · {problem}" for _, page in site.pages[route] for problem in page.over_the_limit()}


@pytest.mark.parametrize(
    "route",
    [
        pytest.param(route, marks=pytest.mark.xfail(reason=f"#{issue}", raises=AssertionError, strict=False))
        for route, issue in NOT_CAPPED_YET.items()
    ],
)
def test_known_overflowing_route_is_capped(site, route):
    problems = _problems(site, route)
    assert not problems, "\n".join(sorted(problems))


def test_no_other_route_shows_more_than_ten_rows(site):
    problems = {problem for route in site.pages.keys() - NOT_CAPPED_YET.keys() for problem in _problems(site, route)}
    assert not problems, "\n".join(sorted(problems))


def test_crawl_reaches_every_page(site):
    """A page nothing links to would never be checked."""
    paths = site.client.get("/openapi.json").json()["paths"]
    pages = [path for path, methods in paths.items() if "get" in methods and not path.startswith("/api/")]
    pages = [path for path in pages if not path.endswith((".json", ".md"))]
    missed = [
        path for path in pages if not any(re.fullmatch(re.sub(r"{[^/]+}", "[^/]+", path), route) for route in site.pages)
    ]
    assert pages
    assert not missed


@pytest.mark.parametrize(
    ("route", "param"),
    [
        ("/activities/sast/findings", "page"),
        ("/activities/sca-reachability", "projects_page"),
        ("/activities/sca-reachability/vulnerabilities", "page"),
        ("/activities/sca-reachability/vulnerabilities/{hash}", "projects_page"),
        ("/activities/secret-scanning", "projects_page"),
        ("/activities/secret-scanning/findings", "page"),
        ("/runs/{uuid}", "sources_page"),
        ("/runs/{uuid}", "entry_points_page"),
        ("/runs/{uuid}", "threats_page"),
    ],
)
def test_pager_moves_through_the_rows_and_clamps(site, route, param):
    url, first = site.pages[route][0]
    last = max(int(value) for link in first.links for value in parse_qs(urlsplit(link).query).get(param, []))
    assert last > 1

    def tables(number: int) -> list[list[str]]:
        response = site.client.get(url, params={param: number})
        assert response.status_code == 200
        return _Page(response.text).table_rows()

    changed = [(old, new) for old, new in zip(first.table_rows(), tables(2), strict=True) if old != new]
    assert len(changed) == 1
    old, new = changed[0]
    assert new and set(old).isdisjoint(new)
    assert tables(last + 1000) == tables(last)
