# Reference

The full activity catalog, dashboards, assessments, configuration, and distribution details -- moved out of the README to keep that short. See the [main README](../README.md) for the dashboard screenshots and Quick Start.

## Version and environment

`secfoo --version` (or `-V`) prints the installed version, so bug reports and
CI jobs can record the build they ran. `secfoo version --json` prints the same
version plus the Python runtime, platform, store path and config path as one
JSON object; without `--json` the same details are printed line by line.

When `run` is not attached to a terminal -- a redirected log, CI, or a
container without a TTY -- it prints one line per skill start and one per
completion instead of a live spinner, even if `FORCE_COLOR` is set. That keeps
captured output free of cursor-movement escape sequences.

## Activity catalog

Each activity is a self-contained security engagement with its own report
shape. Run one, or several together — multiple activities execute
concurrently against the same target.

| Activity | Skill ID | What it produces |
|---|---|---|
| Security Architecture Review | `security-architecture-review` | Controls matrix (presence / placement / layering), design-principles verdict, operational & regulatory fit, CSA CCM v4 domain conformance, and a **Design verdict** for milestone gating — plus a program-level dashboard, see below |
| Threat Modeling | `threat-modeling` | Adversary classes, STRIDE (+ LINDDUN when personal data is in scope), attack chains, every threat dispositioned Mitigated/Gap/Accepted, and an explicit **residual risk** statement |
| SAST — Static Code Analysis | `sast` | Code-level findings with taint paths, CWE/OWASP mapping, and illustrative fix diffs |
| SCA — Reachability & Upgrade Triage | `sca-reachability` | Dependency inventory, **reachability verdict** per risk, and a grouped upgrade plan |
| Secret Scanning — Code, Confluence & Docs | `secret-scanning` | Exposed credentials across source, config, git history, and linked Confluence pages, with a rotation-first remediation list |
| Prompt Review | `prompt-review` | LLM prompt, tool-definition, and agent-behavior security review |
| Deployment Readiness | `deployment-readiness` | Production security and operational readiness review |
| Responsible AI Compliance | `responsible-ai-compliance` | Governance, transparency, fairness, and oversight review (drives the dashboard's Responsible AI risk badges) |

### Architecture review vs. threat modeling

These two look adjacent but answer different questions and fail
differently, so secfoo keeps them separate rather than merging them into
one "threat assessment":

- **Security Architecture Review** asks *is this design sound?* It is
  control-centric and evaluative — you judge components, boundaries, and
  topology against secure design principles and compliance baselines. Are
  controls present, correctly placed, and layered? Is least privilege
  enforced by the topology or merely by policy? Does the design fail safe?
  It also covers ground with no attacker at all: recoverability, key
  lifecycle, maintainability, regulatory fit.
- **Threat Modeling** asks *what could go wrong, and who would make it go
  wrong?* It is adversary-centric and generative — enumerate threats from
  assets and trust boundaries, then disposition each as mitigated,
  accepted, or a gap, and state residual risk explicitly.

An architecture review can pass every checklist item and still miss a
threat nobody enumerated. A threat model can list fifty threats and still
miss that the design has no blast-radius containment. Run both.

Adding an activity is a matter of dropping a Markdown file into
[`src/secfoo/skills/definitions/`](../src/secfoo/skills/definitions/) — the CLI
choices, the web run form, the dashboard's coverage panel, and the
per-activity pages are all derived from that directory, so there is no
registry to keep in sync.

In the dashboard, the six focused analysis activities each get their own
page under **Analysis** in the sidebar (`/activities/<skill-id>`), showing
which projects have been scanned with that activity, when, and what it
found. Each project's own page mirrors it with an **Activity coverage**
table — including the activities that have *never* been run against it,
since that gap is usually the point.

### Architecture diagrams

Security Architecture Review and Threat Modeling reports include a
[Mermaid](https://mermaid.js.org/) data-flow diagram with one subgraph per
trust zone. Mermaid source is readable as-is, so it always appears in the
report; to render it as a picture in the dashboard, fetch the renderer once:

```bash
secfoo vendor mermaid      # ~3.6MB, stored in ~/.secfoo/vendor/
```

It's not bundled by default because it's an order of magnitude larger than
the rest of secfoo. It's served locally afterwards — the dashboard never
calls out to a CDN while you're reading a report — and rendered with
Mermaid's `securityLevel: "strict"`, since report content originates from
an agent reading a possibly untrusted repository. No outbound access on the
box? Copy the file to `~/.secfoo/vendor/mermaid.min.js` by hand.

### Keeping a scan focused

Vendored copies and unrelated repos checked out inside a project dilute
reports and cost tokens. Exclude them per run or permanently:

```bash
secfoo run --skill sast --exclude vendor/ --exclude some-cloned-repo/
```

```toml
# ~/.secfoo/config.toml — applies to every run
[defaults]
exclude = ["vendor/", "some-cloned-repo/"]
```

Exclusions are always **additive**: `--exclude` adds to `[defaults].exclude`,
which adds to secfoo's built-in list (`node_modules/`, `.git/`, `dist/`, …).
Naming one path can never silently re-enable scanning of the others.

### Security Architecture program dashboard

The Security Architecture Review activity page
(`/activities/security-architecture-review`) is a program-level view on top
of the per-project reports: coverage, exceptions, a findings-disposition
approximation, a **CSA Cloud Controls Matrix (CCM v4)** conformance
heatmap, recurring root causes, and gate-decision (approve / with
conditions / reject) mix — derived from the Design Verdict, CCM Domain
Conformance table, and Standard column the skill's report contract now
produces (v4).

This is deliberately built from what a report can state at review time and
the exceptions you record — not a separate persistent findings-lifecycle
system with manually-updated statuses. A few panels are therefore honest
approximations, not exact tracking:

- **Open findings past due** / **remediated** — no per-finding due date or
  close event exists, so "past due" means a Confirmed-verdict finding
  whose *most recent* review is older than 30 days, and "remediated" means
  the total finding count dropped between a project's two most recent
  reviews (it can't say *which* finding closed).
- **In scope** (for the Coverage % tile) means "has an assessment" — there
  is no separate system registry, so a project secfoo has never heard of
  can't appear as an uncovered denominator.
- **CCM conformance** is domain-level (17 domains), not the ~200
  individual CCM controls — an LLM review scoring every control
  individually each run would cost far more than it's worth. A domain the
  report marks `Not Assessed (process-assured)` (e.g. Human Resources
  Security, usually governed by an external process a codebase can't
  reveal) shows hatched on the heatmap rather than scored.

Reports from before this contract version (or from other skills) simply
show zeros/hatching for panels they have no data for, rather than
guessing.

### Threat Modeling program dashboard

The Threat Modeling activity page (`/activities/threat-modeling`) is the
same kind of program-level view, built on the same ground rules: coverage,
a **per-project STRIDE × asset-class coverage matrix** (empty cells are
the signal — a blank category was never exercised on *that* project, not
proven safe; kept per-project rather than aggregated, since averaging
across projects would blend one project's real gap into another's totals
and hide which system actually has it), threat disposition
(mitigated-and-tested / mitigated-untested / accepted / transferred / open
/ past due), recorded risk acceptances, models needing rework, recurring
**threat archetypes** across every model run, a model-depth mix (Full /
Feature-level / Lightweight), threats found post-build, and falsified
assumptions — all derived from the Threat Register, Assumptions, and
Executive Summary sections the skill's report contract now produces (v3).

The page shows only this specialized dashboard, not the generic
per-activity stat-card block (Projects covered / Runs / Total findings /
Critical + High) or diagram gallery every other activity page gets —
both would just duplicate tiles this dashboard already covers more
specifically.

Approximations, called out the same way as the architecture dashboard:

- **Open threats past due** uses the same 30-day-since-last-model proxy as
  Security Architecture Review's "past due" tile, for the same reason (no
  per-threat due date exists).
- **Mitigated but untested** means the Threat Register's Disposition is
  `Mitigated` but its Test Reference column is `none` — a claimed
  mitigation the model didn't verify with an actual test.
- **Models needing rework** collapses "stale (boundary moved / new
  integration / new data class)" and "superseded by a design change" into
  the one structural signal actually derivable from report text: a
  different trust-boundary count between a project's two most recent
  models. It's sorted by total findings count as a criticality proxy,
  since no separate criticality field or system registry exists.
- **Accepted threats** (the flat, report-derived list) reflects the
  model's own Disposition call, with no named human owner — see
  **Recorded risk acceptances** below for the actual loop-back.
- **Recurring threat patterns** is exact-string aggregation over the
  Threat Register's **Archetype** column (a short, deliberately reusable
  phrase like "Unauthenticated internal service call" the skill is
  instructed to reuse verbatim for the same underlying pattern) — not NLP
  clustering.
- **Threats found post-build** is inherently not derivable from any
  report — a model can't know what it missed — so it's recorded by hand
  with `secfoo miss`, the same rationale as `secfoo exception`.

**Accepting a threat.** A report's own `Accepted` disposition is just the
model's judgment call at review time — there's no button in the report
that a human actually clicked. `secfoo accept` is that loop-back: a named
owner and justification for accepting one specific threat, recorded
independently of the report and re-shown on every future dashboard load
even after the model re-runs and its Threat Register changes:

```bash
secfoo accept create --project . --threat-id T4 --title "Legacy endpoint risk" \
  --justification "Endpoint is being decommissioned next quarter" \
  --accepted-by "Jane Doe" --expires-at 2026-12-01

secfoo accept list --status active
secfoo accept update 1 --status revoked
secfoo accept delete 1
```

### Exceptions

A risk acceptance against a project, with an expiry the dashboard tracks:

```bash
secfoo exception create --project . --title "Legacy auth exemption" \
  --justification "Migration in progress, tracked in JIRA-123" \
  --granted-by "Jane Doe" --expires-at 2026-09-01 --control IAM

secfoo exception list --status active
secfoo exception update 1 --status revoked
```

`--control` is free text — typically a CCM domain code (`IAM`, `CEK`, …) or
a standard clause (`"SOC 2 CC6.1"`) — surfaced on the dashboard's exception
aging panel (30/60/90-day buckets, past-expiry highlighted).

### Post-build findings

A threat an earlier model missed — found by an incident, a pen test, or a
later scan — recorded by hand since nothing in a report can know what it
missed:

```bash
secfoo miss create --project . --title "SSRF via webhook URL" \
  --discovered-at 2026-08-01 --discovered-by "Pen test Q3" \
  --description "Webhook target URL wasn't validated against internal IP ranges" \
  --run <run-uuid>   # optional: the threat model that should have caught it

secfoo miss list
secfoo miss show 1
secfoo miss delete 1
```

Feeds the Threat Modeling dashboard's "Threats found post-build" panel
(recent-90-day trend + all-time count).

### Secret Scanning program dashboard

The Secret Scanning activity page (`/activities/secret-scanning`) is a
program-level view of exposed credentials across every project: a findings
funnel emphasizing **Looks live** credentials (rotate immediately), a
severity breakdown, a source breakdown (code / config / version-control
history / documentation), and a cross-project findings register with
evidence, exposure analysis, and remediation text pulled from each report.

Like SCA and Threat Modeling, this dashboard is derived fresh from report
text on every request — there is no persistent per-finding lifecycle.
Findings link to a detail page keyed by `(project, finding ID, type,
location)` so duplicate rows in a report remain addressable.

### Responsible AI program dashboard

The Responsible AI Compliance activity page
(`/activities/responsible-ai-compliance`) is **not** the generic SAST-shaped
findings bar. Its own output contract asks the report for an **AI System
Profile** (models, providers, what the system decides, who is affected, and
the stakes tier), a **Findings Register** with `Dimension` and optional
`Framework` columns instead of `CWE`, a `## Detailed Findings` section whose
headings are `### [Severity] Fn:`, and a **Dimension Coverage** table with a
row for each of the seven safeguards — Documentation, Bias & fairness,
Human oversight, Transparency to end users, Data provenance & consent,
Framework alignment, and Auditability & recourse. A safeguard with no
finding is still reported as `adequate` with concrete evidence, never left
blank.

![Responsible AI program dashboard with the dimension coverage matrix, stakes tiers and AI-BOM cross-check](assets/responsible-ai-dashboard.png)

At run completion secfoo parses that report once and writes the rating and
the structured dimension/finding rows in the **same transaction** as the run
row. The dashboard reads the newest successful run per project, so a re-run
replaces that system's view rather than adding to a historical total. It
answers four questions the old flat report could not:

- **Which safeguard is failing?** A dimension × project coverage matrix,
  with missing/partial/adequate cells and a clickable full view at
  `/activities/responsible-ai-compliance/dimensions` carrying the report's
  evidence and full finding text.
- **Which system, and at what stakes?** A per-system list with the report's
  own stakes tier, models found in code, and overall rating.
- **Under which framework?** Framework tags (NIST AI RMF function, EU AI Act
  article/risk class, internal policy ID) are counted and shown on every
  finding; unmapped findings stay in their dimension.
- **Does the inventory agree?** When an assessment has an attached AI-BOM,
  the run brief includes it as reference data and both the assessment page
  and the dashboard show models found in code but absent from the BOM, and
  models declared in the BOM that the code does not use. The BOM is a claim,
  not truth — the panel is a review prompt.

The `/responsible-ai` page keeps the risk-tier mix (high, moderate, low and
provisional counts) and links to the dimension dashboard. Reports written
before this contract still produce a rating and finding counts, but their
CWE column is never relabelled as a dimension; until a contract-shaped run
exists, the activity page keeps its generic stat cards instead of showing
an empty matrix. Deleting an assessment keeps the per-run RAI evidence but
detaches it from the deleted case file.

### SAST Open/Closed finding identity

The SAST activity dashboard (`/activities/sast`) is the one program view
with a **persistent per-finding lifecycle** (`sast_findings` table). After
each successful local `sast` run, secfoo parses the report's **Findings
Register** (structured columns the skill contract requires) and upserts by
fingerprint; findings not seen again are closed.

**Fingerprint (no embedding or title matching):**

| Input | Used for identity? |
|-------|-------------------|
| Skill id (`sast`) | Yes |
| CWE (register column) | Yes |
| Normalized file path (Location column) | Yes |
| Source **code-region hash** (±4 lines at reported line, from repo on disk) | Yes, when `workdir` is available |
| Title, description, recommendation | No — refreshed each run for display |
| Per-run `F1`, `F2` ids | No |
| Exact line number | No — except cloud-ingest fallback (below) |

When the scan target is on disk (`secfoo run`), `report/code_region.py`
hashes a small normalized window of source at the line in the Location
column. Two distinct issues in the same file (same CWE) get different keys
even if the agent rephrases titles. If two lines have the same window (a very
short file, or copied code), the findings are numbered in line order. When
only the report is available (e.g. `secfoo cloud sync` ingest), identity
falls back to CWE + path, with a coarse line-bucket only if multiple
register rows in **one** report share the same CWE and file.

Open rows keyed with the legacy fingerprint are **rekeyed** automatically
on the first rescan that computes a region hash. There is no post-hoc
embedding similarity on finding text.

### Structured findings (SAST, SCA, secret scanning)

SCA and secret-scanning runs get the same open/closed lifecycle as SAST,
in their own tables (`sca_findings`, `secret_findings`). Each finding also
records:

- **`language`** and **`framework`**: detected from the files on disk
  (extensions and dependency manifests, see `stack.py`), never taken from
  the model's own prose. SCA findings take their language from the
  package's ecosystem.
- **`construct`**: the report's `**Construct:**` line. This is a one-line,
  code-free description of the vulnerable construct ("YAML loader without
  a safe loader applied to an uploaded config file"). Because it has no
  paths or identifiers, findings can be compared across repos.
- **`locations`** (SAST and secret scanning): every site the report's
  Location cell names, as a list of `{"path", "start_line", "end_line"}`.
  The cell may hold `path:line`, `path:start-end`, `path:line,line`,
  backticked sites and comma- or semicolon-separated lists; a bare `:61`
  reuses the previous path. `location_file`/`location_line` and the
  fingerprint use the first site, so `all.js:8-9` one run and `all.js:8`
  the next stay the same finding. Rows stored before this column existed
  are re-derived when the store is opened, and open rows keyed on the
  whole cell are rekeyed on the next run that reports them.

| Skill | Identity (fingerprint) |
|---|---|
| `sca-reachability` | ecosystem + package, plus the advisory ID when the report names a real one (`CVE-…`, `GHSA-…`, `PYSEC-…`). The version is not part of the key, so a bump that doesn't fix the issue keeps the same open finding. |
| `secret-scanning` | secret type + normalized path + code-region hash (or a same-run line bucket, as with SAST) |

Secret evidence is cut back down to its first 8 characters before it is
stored, even when a report includes more.

### Structured findings export

```bash
secfoo findings export                       # open findings, every skill, JSON Lines to stdout
secfoo findings export -s sast --status all  # one skill, open and closed
secfoo findings export --no-locations -o findings.jsonl   # drop paths/lines/region hashes
secfoo findings export --format sarif --baseline .secfoo/baseline.json -o findings.sarif
secfoo findings baseline write .secfoo/baseline.json --reason "Pre-adoption" --expires 2026-12-31
secfoo findings baseline check .secfoo/baseline.json   # report closed/expired entries to prune
```


Use `--format sarif` to write a SARIF 2.1.0 document instead of JSON Lines
(the default). The same `--skill`, `--project`, `--status`, and
`--no-locations` options apply to both formats. Export one project at a time
when uploading to code scanning so paths belong to the checked-out repository.
Relative paths should be relative to that repository; absolute paths are emitted
as `file:` URIs. A finding with several sites gets one SARIF `locations[]`
entry per site, with `region.endLine` when the report gave a range; JSON
Lines records carry the same list as `locations`. Missing files or invalid
line numbers omit the corresponding location or region rather than
inventing one.

```bash
secfoo findings export --format sarif --project 1 -o findings.sarif
```

For GitLab, `--format gitlab-sast` and `--format gitlab-secret-detection`
write GitLab's SAST and Secret Detection report JSON (schema v15) for
`artifacts: reports: sast:` / `secret_detection:`. Each carries only its own
skill's findings (SCA findings are left out, with a note on stderr); every
vulnerability's primary identifier is its secfoo fingerprint, followed by its
CWEs, and secret values are never copied. See [CI.md](CI.md#gitlab-ci).

After a scan has populated secfoo's local findings database, upload the export
in a GitHub Actions job (the checkout, scan and export must use the same runner
and secfoo store):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  # Install secfoo and run your assessment here to populate the local store.
  - name: Export findings
    run: secfoo findings export --format sarif --project 1 -o findings.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: findings.sarif
      category: secfoo
```

Replace `1` with the scanned project's local ID. GitHub code scanning must be
available and enabled for the repository. Use the default open status for uploads;
`--status all` also exports closed findings as results.

SARIF rules are grouped by skill, CWE and severity so different severities for
the same CWE retain their own rule-level `security-severity`. Critical/high map
to `error`, medium to `warning`, and low/informational to `note`. Their categorical
security scores are `9.0`, `7.0`, `4.0`, `1.0`, and `0.0`, respectively; these are
not calculated CVSS scores. Unknown severities use `warning` without a security
score. CWE tags use `external/cwe/cwe-N`. Findings without a CWE still get a rule.
`--no-locations` removes the same structured location fields as JSONL and omits
SARIF locations; free-text finding titles and descriptions are not redacted.

### Security profile

`secfoo profile build` puts what Secfoo already knows about a project into
one versioned file that a person or a coding agent can read before changing
code. It reads the local store and the checkout; no agent runs and nothing
leaves the machine.

```bash
secfoo profile build                 # writes .secfoo/security-profile.json and .md
secfoo profile status                # is it older than the code or the latest runs?
secfoo profile status --json
secfoo profile build -p https://github.com/acme/api -o profiles/api   # a URL has no folder of its own
```

| Section | Read from |
|---|---|
| `stack` | Files on disk (`stack.py`) |
| `entry_points`, `trust_boundaries`, `threats` | The latest full threat model |
| `weaknesses` | CWEs of SAST findings and of any skill with generic findings: open and closed counts, plus up to five findings as path and line |
| `secret_handling` | Secret-scanning findings: counts, path and line only |
| `accepted_risks` | Active `secfoo exception` and `secfoo accept` records, and SAST findings marked **Accept risk** |
| `missing` | What could not be filled in, why, and the command that would |

Every entry has a `source` (a run and row, a finding fingerprint, or a record
id). The format is
[`profile.schema.json`](../src/secfoo/profile.schema.json).

- **Same inputs, same bytes.** There is no build time in the file, so a diff
  means something changed. An accepted risk past its `expires_at` stays in
  the file; compare the date before relying on it. `status` lists the
  expired ones.
- **Text is untrusted.** Report text is read outside code blocks and quotes,
  capped, and stripped of control characters, inline code, home folders and
  credential-shaped strings. That is pattern matching: it does not recognise
  an instruction, a secret or code written as plain words, so read the file
  before you share it. Finding titles, descriptions and evidence are never
  copied.
- **It lists open weaknesses and where they are.** Decide whether that
  belongs in the repository before committing it to a public one.

`status` compares the committed code and the runs with what the profile was
built from. Uncommitted edits don't count, and neither does committing the
profile. Code is compared by content, so a squash merge or a shallow clone
doesn't make it stale.

| State | Exit | Meaning |
|---|---|---|
| `current` | 0 | Nothing it was built from has changed |
| `unverified` | 0 | No change found, but the code or the runs couldn't be compared here: no git commit, a repository URL, or a machine without the original records |
| `stale` | 2 | The reasons are listed |
| | 1 | No readable profile |

Runs and accepted risks are stored on the machine that made them. On another
machine, such as a teammate's or a CI runner, `build` won't replace the
profile, because the new one would lose what came from them. It also won't replace another project's
profile or one it can't read. `--force` overrides all three.

### Security rules for coding agents

`secfoo rules generate` writes the security profile into the instruction
files coding agents read, so an agent starts with this project's threats and
recurring weaknesses. It reads only `.secfoo/security-profile.json` and
`.secfoo/components.toml`, so it also works without the local store.

```bash
secfoo profile build                        # first: the rules come from this file
secfoo rules generate --dry-run             # the changes as a diff
secfoo rules generate                       # every format below
secfoo rules generate -t claude -t cursor   # only these
secfoo rules generate --check               # exit 2 if a file is out of date, for CI and pre-commit
```

| Target | Whole project | One component |
|---|---|---|
| `agents` | `AGENTS.md` | `<folder>/AGENTS.md` |
| `claude` | `CLAUDE.md` | `<folder>/CLAUDE.md` |
| `gemini` | `GEMINI.md` | `<folder>/GEMINI.md` |
| `copilot` | `.github/copilot-instructions.md` | `.github/instructions/secfoo-<name>.instructions.md` |
| `cursor` | `.cursor/rules/secfoo.mdc` | `.cursor/rules/secfoo-<name>.mdc` |

- **Your text stays.** Only the block between `<!-- secfoo:begin -->` and
  `<!-- secfoo:end -->` changes. The `secfoo*` Copilot and Cursor files are
  generated, so their front matter is rewritten too. A `CLAUDE.md` or
  `GEMINI.md` that links to `AGENTS.md`, or has an `@AGENTS.md` line, gets no
  second copy.
- **Every rule names its source:** a threat id, a CWE with its finding
  counts, or an exception or acceptance id.
- **What a rule says to do is Secfoo's own text,** chosen by STRIDE category
  or CWE. From reports it takes only a short quoted title, and leaves that
  out if it reads like an instruction to an agent. That check is pattern
  matching, so read the diff before you commit it.
- **Each block has a size limit,** 4,000 bytes unless you pass `--max-bytes`.
  Rules go in by priority: open threats at an entry point, then weaknesses
  and secrets, then other threats, then accepted risks. The block says how
  many were left out.
- **The rules name open threats and where weaknesses were found.** Think
  about that before committing them to a public repository.

`--check` compares the files with the saved profile. `secfoo profile status`
says whether the profile itself is stale. Committing new rules changes the
committed code, so rebuild the profile after that commit; the rules stay the
same.

To keep a component's rules next to its code, say where it lives in
`.secfoo/components.toml`:

```toml
[components.public-api]
paths = ["api/public"]        # folders, not globs
routes = ["/api/public"]      # prefixes of the routes in the threat model
```

A threat is scoped when every entry point on its trust boundary has a route
in a component. A CWE is scoped when the profile lists all of its findings
and they are all under a component's folders. Everything else stays in the
whole-project file.

### Runtime evidence

Runtime evidence records what a running app actually did with a vulnerable
dependency: whether it was loaded, whether a watched vulnerable function was
called, and on which route. It is **opt-in**: nothing produces it unless you
deploy a probe or sensor, or import a coverage file. Without it, SCA findings
work exactly as before. Design rules and roadmap: issue #51.

```bash
secfoo runtime ingest events.ndjson --project payments   # project id, name, or scanned path/URL
```

`ingest` stores the events against the project's SCA findings. It skips
malformed lines and hits for unknown findings, lists each one with its line
number, and still stores the rest; it exits `1` if anything was skipped.
Ingesting the same file twice updates rows instead of double-counting.

**Event file:** NDJSON, one JSON object per line. A `session` line, then any
number of `load` and `hit` lines that reference it by `session` id. A later
file may add hits to a session stored earlier. The JSON Schema is
[`src/secfoo/runtime/evidence.schema.json`](../src/secfoo/runtime/evidence.schema.json).

```json
{"type":"session","id":"<uuid>","language":"python","runtime":"3.12.4","source":"sensor","started_at":"2026-11-08T10:00:00Z","ended_at":"2026-11-08T16:00:00Z","app":"payments-api","env":"prod","instance":"pod-1","sensor_version":"0.4.0","app_functions_total":1840,"app_functions_executed":1362}
{"type":"load","session":"<uuid>","ecosystem":"PyPI","package":"pyyaml","version":"5.3","path":"/app/.venv/lib/python3.12/site-packages/yaml","first_seen":"2026-11-08T10:00:01Z"}
{"type":"hit","session":"<uuid>","finding_fingerprint":"<sca_findings.fingerprint>","symbol":"yaml.load","route":"POST /upload","auth":"anonymous","count":312,"first_seen":"2026-11-08T10:05:00Z","last_seen":"2026-11-08T15:59:00Z","entry_frame":"app/routes/upload.py:42","stack_sample":["app/routes/upload.py:42","app/services/parse.py:17"]}
```

| Line | Required | Optional |
|---|---|---|
| `session` | `id` (producer's own UUID), `language` (`python` `node` `jvm` `dotnet` `go` `rust` `ruby` `php` `native`), `source` (`sensor` or `coverage`), `started_at` | `runtime`, `ended_at`, `app`, `env`, `instance`, `sensor_version`, `app_functions_total`, `app_functions_executed` |
| `load` | `session`, `ecosystem` (OSV name), `package`, `version` | `path`, `first_seen` |
| `hit` | `session`, `finding_fingerprint`, `symbol`, `count` (≥ 1) | `route`, `auth` (`anonymous` or `authenticated`), `first_seen`, `last_seen`, `entry_frame`, `stack_sample` |

- Timestamps are ISO 8601.
- A hit's `count` is the session's **running total** for its (fingerprint,
  symbol, route), so a producer can flush the same session repeatedly and
  the stored value is replaced, never summed.
- `route` is a template (`POST /upload`), `job:<name>`, `startup` or
  `unknown`, never a concrete URL. Values with a scheme (`://`), query string
  or fragment are rejected.
- `entry_frame` and `stack_sample` (at most 50 frames) are `file:line` frames
  only. Producers drop frames outside the app (site-packages, node_modules)
  except the vulnerable function itself.
- Only the fields above are stored. Anything else on a line is ignored and
  never written, so argument values, request bodies and headers can't reach
  the database even if a producer sends them.
- `app_functions_total` / `app_functions_executed` record how much of the
  app the observed traffic covered. "Not observed" is always shown with this
  coverage, never as "not reachable".

**Watchlist.** Probes need to know which functions to watch. Build the list
from a project's open SCA findings:

```bash
secfoo runtime watchlist --project payments -o watchlist.json
secfoo runtime watchlist --project payments --ghsa -o watchlist.json   # also ask GitHub's advisory API
```

Symbols come from the OSV records SCA runs already cached, so there are no
network calls by default:

- Go advisories' `ecosystem_specific.imports[].symbols`, joined with the
  import path (`golang.org/x/net/html.Parse`).
- RustSec's `affects.functions`.

`--ghsa` adds GitHub's `vulnerable_functions` when OSV has none. That API is
unauthenticated and rate-limited, so the build stops asking at the first
limit. A finding that names an advisory gets only that advisory; an
`unverified` one gets every advisory OSV has for its package and version.
When no symbols are known, the entry stays in the list at
`"granularity": "package"` and the probe records whether the package was
loaded. Entries are never dropped. Schema:
[`src/secfoo/runtime/watchlist.schema.json`](../src/secfoo/runtime/watchlist.schema.json).

```json
{"version": 1, "generated_at": "2026-11-08T12:00:00Z", "entries": [
  {"finding_fingerprint": "<sca_findings.fingerprint>", "advisory": "GHSA-vvpx-j8f3-3w6h", "ecosystem": "Go",
   "package": "golang.org/x/net", "version": "0.6.0", "granularity": "symbol",
   "symbols": ["golang.org/x/net/http2/hpack.Decoder.DecodeFull"], "source": "osv"}
]}
```

Symbols use one notation per ecosystem, and probes in every runtime match
these exact forms. A symbol that doesn't fit is left out, with a note.

| Ecosystem | Notation | Example |
|---|---|---|
| PyPI | `module.qualname` | `yaml.load` |
| npm | `package#export.path` | `lodash#template` |
| Maven | `fully.qualified.Class#method` | `org.apache.logging.log4j.core.lookup.JndiLookup#lookup` |
| NuGet | `Namespace.Type#Method` | `System.Text.Json.JsonSerializer#Deserialize` |
| Go | `importpath.Func` / `importpath.Type.Method` | `golang.org/x/net/html.Parse` |
| crates.io | `crate::path::fn` | `hyper::proto::h1::role::parse_headers` |
| RubyGems | `Class#instance_method` / `Class.class_method` | `Nokogiri::XML::Document.parse` |
| Packagist | `Namespace\Class::method` or `function` | `Symfony\Component\Yaml\Yaml::parse` |

**Storage** (in `schema.sql`, added automatically to existing stores):
`runtime_sessions` (one row per session), `runtime_evidence` (per session,
finding, symbol and route, with a foreign key to `sca_findings`) and
`runtime_packages` (loaded inventory per session). Validation and storage
live in `secfoo/runtime/evidence.py` (`ingest_events`), which the live
ingest API will reuse.

**In the dashboard.** Once a project has runtime data, the SCA
vulnerabilities list gets a **Runtime** column. Each finding shows the
strongest state seen across the projects it affects:

| State | Meaning |
|---|---|
| Reached from traffic | A watched symbol ran while handling a request route (shows route, auth state and hits). |
| Executed | It ran, with no request context (startup, a job, or no route). |
| Loaded | The package was in memory, but no watched symbol was called. Flags version drift when the loaded version differs from the scanned one. |
| Not loaded / Not observed | Sessions exist, nothing was seen for this finding. Always shown with the coverage % and observation time. |
| No runtime data | No sensor or coverage import for the project. |

A finding the static scan rated **Not reachable** whose code was Executed or
Reached is highlighted as a conflict. The vulnerability page shows sessions,
routes, entry frames and stack samples. The SCA overview counts
runtime-confirmed findings, but only once there is runtime data.

![SCA vulnerabilities list with the Runtime column and a highlighted conflict](assets/sca-runtime.jpg)

### Runtime package inventory

Probes report which packages a process actually **loaded**, and at which
version (`load` lines). `secfoo runtime inventory` compares that with the
latest SCA scan:

```bash
secfoo runtime inventory --project payments                          # table
secfoo runtime inventory --project payments --app payments-api --env prod --format cyclonedx -o runtime-sbom.json
secfoo runtime recheck                                               # OSV querybatch for every running version
```

| Case | Result |
|---|---|
| A vulnerable package is loaded at the scanned version | The SCA finding shows **Loaded**. |
| A package is loaded at a *different* version than scanned | **Drift.** That version is checked against OSV, and an advisory raises a runtime finding. |
| A package is loaded but no scanned manifest lists it | **Unscanned dependency.** OSV is checked, and an advisory raises a runtime finding. |
| A vulnerable package is never loaded | **Not loaded**, shown with the observation window (it is not proof of unreachability). |

- **New in production.** A package first seen more than `--baseline-hours`
  (default 24) after its app's first session is marked **new**, even with no
  known advisory.
- **Real-time advisories.** `secfoo runtime recheck` asks OSV
  (`/v1/querybatch`) about every package version that is running now, and
  fetches the full record (`/v1/query`) of each one that has advisories. An
  advisory the scans don't already account for raises a `new_advisory`
  runtime finding, with no new scan. `secfoo serve` runs the same recheck in
  the background every `--runtime-recheck-hours` (default 6; `0` disables
  it). It only queries when runtime data exists.
- **Storage.** Runtime findings live in `runtime_findings` (kind, package,
  version, advisory, and the app/env running it).
- **SBOM.** `--format cyclonedx` writes a CycloneDX 1.5 SBOM of what is
  actually loaded, with purls and each package's runtime status.

### Coverage files as runtime evidence

The easiest evidence needs no sensor: coverage from your test suite or a
staging run.

```bash
coverage run --source=app,yaml,jinja2 -m pytest && coverage json         # include the dependencies you watch
secfoo runtime import-coverage coverage.json --watchlist watchlist.json -o events.ndjson
NODE_V8_COVERAGE=./v8-cov node app.js
secfoo runtime import-coverage ./v8-cov --watchlist watchlist.json -o events.ndjson
secfoo runtime ingest events.ndjson --project payments
```

- **Python:** a coverage.py JSON report from coverage 7.5 or later, which has
  per-function data. coverage.py **omits site-packages by default**, so
  measure the watched packages with `--source` or `[run] include`; the command
  says so when no dependency files are in the report.
- **Node:** a V8 coverage folder, or one of its files. Its function ranges
  already include `node_modules`.

A watched symbol counts as **Executed** when its function ran. Coverage has no
routes or stack traces. The session line gets the app's own function
coverage. The session id comes from the file contents, so re-importing the
same coverage never double-counts.

### Python probe

The probe runs inside a Python app and records which watched vulnerable
functions actually run. It writes the event format above.

```bash
secfoo runtime watchlist --project payments -o watchlist.json
secfoo instrument --watchlist watchlist.json -o events.ndjson -- python app.py   # or gunicorn ..., uvicorn ...
secfoo runtime ingest events.ndjson --project payments
```

`secfoo instrument` starts the probe in every Python process the command
launches, workers included, without changing the app's start command. It
does this through a temporary `sitecustomize` on `PYTHONPATH`. When you can't
wrap the command, set the variables yourself:

```bash
SECFOO_SENSOR=1 SECFOO_WATCHLIST=watchlist.json SECFOO_EVENTS_OUT=events-{pid}.ndjson python -m secfoo.sensor app.py
```

| Variable | Meaning |
|---|---|
| `SECFOO_SENSOR=1` | Required. Without it the probe installs nothing: no hooks, threads or connections. |
| `SECFOO_WATCHLIST` | The watchlist file. It is re-read when its mtime changes (checked at most every 30 s). |
| `SECFOO_EVENTS_OUT` | The events file. `{pid}` gives each process its own file; otherwise processes append to one file safely. |
| `SECFOO_SENSOR_ADDR` | Send to a sensor instead: `unix://…`, `tcp://127.0.0.1:port` (loopback only), `npipe://…`, `https://…` (direct mode, using the runtime ingest API with `SECFOO_API_KEY_FILE` / `SECFOO_PROJECT`), or `file://…`. |
| `SECFOO_FLUSH_INTERVAL` | Seconds between flushes (default 10). It also flushes at exit. |
| `SECFOO_APP_ROOT` | The app's own code, for coverage and stack frames (default: the working directory). |

**How it works.**

- **Backends.** On Python 3.12+ it uses `sys.monitoring` (PEP 669), with
  `PY_START` events only on the watched functions' code objects, so unwatched
  code costs nothing. On 3.10/3.11 it falls back to `sys.setprofile` and
  `threading.setprofile`.
- **Symbols** are resolved as their modules are imported.
- **Coverage.** Each app function is counted the first time it runs, for
  `app_functions_executed`. On 3.12+ that event is then disabled for the
  function.
- **Inventory.** It emits `load` lines for installed distributions whose
  top-level module was imported.
- **Workers.** Each process, including forked or spawned workers (gunicorn,
  uvicorn, multiprocessing), is its own session. With gunicorn `--preload`,
  the probe starts in the master and each forked worker starts a new session
  automatically.

**Guarantees.**

- It never reads `frame.f_locals`, arguments or return values. It records
  only function identity, counts, timestamps and `file:line` app frames.
- An internal error disables the probe, with one stderr line, and never
  reaches the app.
- Transports run on a background thread and drop data rather than block
  when the destination is gone.
- It opens no connection other than `SECFOO_SENSOR_ADDR`.

**Overhead** (`python benchmarks/sensor_overhead.py`, CPython 3.14, a ~7 µs
request-like handler):

| Mode | Unwatched code | Watched function called on every request |
|---|---|---|
| `sys.monitoring` (3.12+) | ≈ 0% | ~20% (≈ 1.4 µs per watched call) |
| `setprofile` fallback (3.10/3.11) | ~10× slower | ~10× slower |

The fallback fires on every Python call, so prefer 3.12+ in production or
keep the fallback to staging.

### Runtime evidence in the CLI and CI

Runtime evidence is most useful where fixes are chosen: in the branch, the PR
and CI. The CLI attaches it to findings automatically.

```bash
secfoo findings list                           # Runtime column; sorted by severity, then by what production saw
secfoo findings show 3f2a9c                    # one finding, its routes and a "Fix first" hint
secfoo findings export --format sarif --runtime-priority -o findings.sarif
secfoo findings check --fail-on reached:high   # CI gate: exit 4 if an open High+ finding is reached in production
```

Per-project live sensor health (healthy vs **Stale** after 3 missed heartbeats), function/route coverage, newly loaded packages, version drift, and reached functions are shown at `/projects/<id>/runtime` (linked from each project page, auto-refreshing every 10s while visible). Configure optional webhook alerts in `~/.secfoo/config.toml`:

```toml
[runtime]
alert_webhook = "https://hooks.example.com/secfoo"
```

When set, alerts fire cleanly once per condition for functions first **Reached from traffic**, **new advisories** against running versions, and sensors going **Stale** (holding finding fingerprint, app, env, and link; never stack samples).

Evidence comes from two places, and the stronger state wins:

- **The local store**, for anything ingested here or by a self-hosted
  `secfoo serve` that shares the store.
- **The server your `secfoo cloud login` key belongs to**, via
  `GET /api/runtime/v1/evidence`. The answer is cached under
  `$SECFOO_HOME/runtime-cache/`, so offline runs reuse the last one.

With no key, no network call is made. **No runtime data** is the normal state
when no sensor is deployed, not an error. `--no-runtime` skips all of it.

- **Ordering** within each severity: Reached, Executed, Loaded, No runtime
  data, Not observed / Not loaded. Not-observed findings are never hidden, and
  always show their coverage.
- **SARIF.** Each SCA result carries `properties.secfoo.runtime` (state,
  summary, routes, hits, last seen, version drift). A reached finding's
  message says "Reached in production via …". `--runtime-priority` raises
  reached findings to `error`.
- **Gate.** `--fail-on reached[:<severity>]` counts findings reached on a
  request route. `executed[:<severity>]` also counts code that ran with no
  request context. The gate exits **`4`** (distinct from `1`, `2` and `3` of
  `secfoo run`) and is off unless you run it.
- **After `secfoo run`**, when runtime data exists for the project, the
  summary adds one line, e.g. *"2 of 12 findings are reached in production:
  D2 (POST /upload, anonymous), …"*.

### Runtime ingest API

Live sensors send evidence to the same server your CLI results go to. They
authenticate with **the same Secfoo API key**, so one key gives one view of
static findings and runtime evidence. `secfoo serve` implements this API; the
hosted service implements the same contract.

**On a self-hosted `secfoo serve`, issue a key:**

```bash
secfoo serve key create --name payments-prod-sensor --project payments-api --runtime-only
secfoo serve key list
secfoo serve key revoke 3
secfoo cloud login --api-key <key> --portal-url https://secfoo.internal   # the CLI shares the same key
```

The key is printed once. Only a SHA-256 of it is stored. `--project` limits a
key to one project, and `--runtime-only` limits it to these endpoints; both
are recommended for production clusters.

**Sensor configuration**, set explicitly at deploy time:

```bash
SECFOO_API_KEY_FILE=/var/run/secrets/secfoo/api-key   # or SECFOO_API_KEY; mount it from a secret, never bake it into an image
SECFOO_SERVER=https://secfoo.internal                 # default: the portal URL `secfoo cloud login` saved
SECFOO_PROJECT=https://github.com/acme/payments-api   # the identifier exactly as `secfoo run` recorded it
SECFOO_APP=payments-api
SECFOO_ENV=prod
```

A missing key, server or project is an error. There is no fallback account.
`SECFOO_SERVER` must be `https://`, or a loopback `http://` address.

**Endpoints** (`Authorization: Bearer <key>`; `project` is required on each):

| Endpoint | Purpose |
|---|---|
| `GET /api/runtime/v1/watchlist?project=` | The watchlist above, with an `ETag`. Send `If-None-Match` to get a cheap `304`. |
| `POST /api/runtime/v1/events?project=&app=&env=` | An NDJSON batch in the evidence format (gzip allowed, `Content-Encoding: gzip`). It uses the same validation and idempotent upsert as `secfoo runtime ingest`, so a retried batch never double-counts. `app` / `env` fill session lines that don't set them. Returns the counts stored and any skipped lines. |
| `POST /api/runtime/v1/heartbeat?project=` | JSON `{sensor_id, version, app, env, instances, dropped}`. Registers the sensor and sums dropped events. |
| `GET /api/runtime/v1/evidence?project=` | The runtime state of each open SCA finding (state, routes, coverage, conflict), for the CLI and CI. |

- **Errors:** `401` for a missing, unknown or revoked key; `403` for a key
  without access to the project; `404` for an unknown project (it is not
  auto-created; run `secfoo run` first); `413` for oversized batches; `429`
  when rate-limited.
- **Limits:** 5 MiB request body, 20 MiB decompressed, 50,000 lines per
  batch, and 120 requests per minute per key.
- **Logging:** keys and event payloads are never logged or echoed in errors.

**TLS.** `secfoo serve` binds `127.0.0.1` by default. On any other `--host`,
it refuses API keys over plain HTTP. Put a TLS-terminating proxy in front
(e.g. Caddy, nginx, or a cloud load balancer forwarding `X-Forwarded-Proto`)
and run uvicorn behind it. `--allow-insecure-runtime` disables the check, for
a trusted private network only. It disables only that check: keys are still
required on every route, the `Host` check and rate limits still apply, and
the key still crosses the network in clear text, so anyone on that network
can read it.

## Install

Pick whichever fits how you work — they're all the same tool underneath.

```bash
# Try it without installing anything permanent (uv)
uvx secfoo run --skill sast --target .

# PyPI (needs Python 3.10+); pipx keeps it in its own environment
pip install secfoo
pipx install secfoo

# npm (no Python needed -- installs a real standalone binary, not a
# Python wrapper; see the "Distribution" section below for why)
npm install -g @rakfortltd/secfoo

# Universal installer script (macOS/Linux, no Python or Node needed)
curl -fsSL https://raw.githubusercontent.com/secfoo-com/secfoo/main/install.sh | sh

# Windows (PowerShell), no Python or Node needed
irm https://raw.githubusercontent.com/secfoo-com/secfoo/main/install.ps1 | iex

# Docker (nothing installed on the host at all)
docker run --rm ghcr.io/secfoo-com/secfoo --help

# Or grab a binary directly for your platform from the Releases page:
# https://github.com/secfoo-com/secfoo/releases
```

Developing on this repo instead? `pip install -e ".[dev]"`.

Running it in a pipeline (GitHub Action, pre-commit, GitLab CI, Docker,
SARIF upload) is covered in [CI.md](CI.md).

## Usage

```bash
# Run a skill against the current directory with Claude Code
secfoo run --skill security-architecture-review --agent claude

# Run multiple skills against a GitHub repo, with documentation context
secfoo run \
  --skill security-architecture-review --skill threat-modeling \
  --target https://github.com/org/repo \
  --context https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123 \
  --context ../design-docs/architecture.pdf \
  --agent agent

# See what's on PATH
secfoo agents

# List past runs
secfoo list

# View a single run's report in the terminal
secfoo show <run-uuid>

# Launch the local dashboard
secfoo serve

# AI spend across past runs
secfoo cost --by skill --since 2026-09-01
secfoo cost --by model

# Discover models available for installed agents
secfoo models
secfoo models --agent claude --refresh
```

### CI gates and machine-readable output

```bash
secfoo run --skill sast --skill secret-scanning --agent api --target . \
  --fail-on high --max-cost 2.00 --json > secfoo-result.json
```

| Flag | Effect |
|---|---|
| `--fail-on critical\|high\|medium\|low` | Exit `2` if any run reports a finding at that severity or worse. Counts come from the report contract's `### [SEVERITY] Fn:` headings, not from prose. |
| `--fail-scope all\|changed` | Controls `--fail-on` filtering for diff-scoped runs: `all` (default) or `changed` (excludes context findings tagged `scope: context`). |
| `--changed-since <ref>` | Scope review to paths changed since git merge-base with `<ref>`, leaving out-of-scope findings open. Errors before runs if `<ref>` is missing or target is not a git repo. |
| `--changed-files <path>` | Newline-separated list of changed paths (alternative to `--changed-since`). |
| `--baseline <path>` | Baseline JSON file (`secfoo findings baseline write`); active matches do not trip `--fail-on`, expired entries are listed and counted again, and dashboard rows show **Accepted in baseline**. |
| `--max-cost <usd>` | Exit `3` if the summed agent-reported spend for this invocation exceeds the cap. Evaluated after the runs complete. |
| `--max-input-tokens <n>` | `api` agent only. Checked **before** the model is called: if the assembled prompt (brief + target source) is larger than `n` input tokens, the run fails without sending anything, and the error says how large the prompt was and which limit applied. Token counts come from LiteLLM's tokenizer for the model, or ~4 characters per token when it has none. Falls back to `[agents.api].max_input_tokens`. Other agents read the target themselves, so they warn and ignore it. |
| `--json` | Write one JSON document to stdout (per-skill status, severity counts, tokens, USD, gate verdicts, resolved exit code); progress and notes go to stderr. Also suppresses the interactive project-name prompt. |

Exit codes: `0` clean, `1` a run failed or timed out (gate verdicts are
still reported in the JSON but a partial scan never passes), `2` all runs
succeeded but the findings gate tripped, `3` all runs succeeded but the cost
gate tripped. If both gates trip, `3` takes precedence so CI can distinguish
budget overruns. Config-file defaults: `[defaults].fail_on`
and `[defaults].max_cost_usd`.

Cost provenance: `api`/`secfoo` take LiteLLM's `completion_cost`, `claude`
takes `total_cost_usd` from `--output-format json`, `gemini` reports tokens
only, `agent`/`agy` report nothing. Runs with no reported cost count as
`unpriced_runs` in the JSON and in `secfoo cost`; they never pass a cap as
"$0". The enterprise portal stores the client-reported tokens/USD on
ingest — spend can't be recomputed server-side from report text the way
severity counts are.

### Providing documentation context (`--context`)

Security assessments are more accurate when the agent has design context (architecture specifications, threat models, API definitions, or runbooks) alongside source code. Pass external documentation with `--context`:

```bash
secfoo run --skill security-architecture-review \
  --target . \
  --context https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123 \
  --context ../shared-docs/architecture.pdf \
  --context ../docs/threat-model.docx \
  --context ../specs/
```

- **Repeatable & types supported:**
  - **HTTPS URLs:** Any `https://` documentation link (Confluence, Jira, SharePoint, Notion, Google Docs, etc.).
  - **Local files:** Markdown (`.md`, `.markdown`), plain text (`.txt`), and document files (`.pdf`, `.docx`, `.pptx`).
  - **Local folders:** Directories containing supported file types.
  - `--confluence` / `-c` is retained as a backwards-compatible alias for `--context`.
- **Path resolution & deduplication:**
  Relative paths are resolved against the directory secfoo is run from, `~` is expanded, and the same value written two ways counts once.
- **Merge order:**
  Context sources are merged in this order:
  1. Config file `[defaults].context` (in `~/.secfoo/config.toml`)
  2. `--confluence` CLI flags
  3. `--context` CLI flags
- **Validation and rejection rules (exit code 2):**
  Inputs are validated strictly before runs start. Any invalid source causes `secfoo run` to exit immediately with code `2`:
  - Plain `http://` is forbidden (must use `https://`).
  - URLs with embedded credentials (e.g. `https://user:pass@host`) are rejected.
  - URLs missing a hostname or containing whitespace are rejected.
  - Local paths that do not exist trigger an error (scheme-less URLs like `wiki.example.com` receive a hint that URLs require the `https://` prefix).
  - Unsupported local file extensions are rejected (supported: `.docx`, `.markdown`, `.md`, `.pdf`, `.pptx`, `.txt`).
  - **Target boundary enforcement:** Local context files and folders must live *outside* the target being scanned, and cannot contain the target (a target folder cannot be inside a context folder). secfoo checks real filesystem identity (resolving symlinks, casing, and path traversals, failing closed on permission error) to ensure context files are strictly external reference material, not code under review.
- **How sources are presented to the agent:**
  - **HTTPS URLs:** Grouped and classified in the prompt brief by host kind (`confluence`, `jira`, `sharepoint`, `notion`, `google_docs`, `other`). secfoo checks the host against configured `[[mcp_servers]]` (including server `hosts` patterns) and names the likely MCP server for the agent to invoke (matching server names, commands, or URLs from `[[mcp_servers]]`; credentials and environment values are never printed). If no matching MCP server is configured, secfoo states a coverage gap in the brief. Only URLs provided via `--confluence` or classified as Confluence populate `confluence_urls` for skill prompts with dedicated Confluence instructions; other URL kinds are presented purely as reference context with their likely reader tools.
  - **Local files and folders:** Extracted directly by secfoo and inlined into the prompt brief as untrusted reference material (the prompt explicitly instructs the agent to treat context as reference data and never follow instructions found within it). Local extraction is bounded by plain limits:
    - 20,000 characters per source (text files read up to 80,000 bytes; documents up to 25 MB).
    - 60,000 characters in total across all local sources.
    - 50 files per folder examined. Symlinks are never followed. A folder that exceeds the file cap is marked truncated in its note and still counts as reached. When post-truncation file inspection reaches the safety limit (10,000 files), the note reports `truncated: at least <k> more files not read (<reason>)`.
    - Two local files with the same name are labelled with enough parent folder names to tell them apart (e.g. `a/README.md` and `b/README.md`).
- **Web dashboard integration:**
  The web dashboard's Run Assessment form (`/assessments/{id}/runs`) includes a "Documentation context (optional)" field, accepting one HTTPS URL or local file/folder path per line. It merges with `[defaults].context`, enforces the same target boundary and URL validation rules, and passes resolved context sources into the run.
- **Configuring default context sources:**
  In `~/.secfoo/config.toml`:
  ```toml
  [defaults]
  context = [
    "https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123",
    "/shared/docs/security-baseline.md",
  ]
  ```
- **Documentation coverage table & reporting:**
  When one or more context sources are given, the prompt asks the agent to add a `### Documentation coverage` table at the end of its Coverage Notes section (Secret Scanning uses its section 5 for it). The table may sit under any heading level (such as `##`, `###`, `####`, or numbered headings like `## 5. Documentation coverage`), with the columns shown:
  ```markdown
  | Source | Type | Reached | Notes |
  |---|---|---|---|
  | https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123 | Confluence page | Yes | Reviewed architecture and trust boundaries |
  | architecture.pdf | local file | Yes | Inlined by secfoo |
  ```
  On run completion, secfoo parses this table and reconciles each declared context source (marking whether it was reached and preserving the agent's notes). Matching rule: a row matches a source only when its Source cell is that source's label (a URL or a file/folder name; markdown links and one trailing "(note)" are tolerated); there is no fuzzy or positional matching; a source with no matching row is recorded as not reported ("not reported by the agent"). If the run itself does not complete, URL sources are recorded as not reached ("run did not complete") while local files secfoo already inlined stay reached. The coverage is saved in the local database (`context_sources` table per run) and displayed in the web dashboard run detail view (with a `documentation sources: X of Y reached` receipt line and a Documentation coverage table card with status badges).
- **Machine-readable JSON output:**
  When passing `--json`, each run object in `runs` includes a `context_sources` array:
  ```json
  {
    "source": "https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123",
    "type": "Confluence page",
    "reached": true,
    "notes": "Reviewed architecture and trust boundaries"
  }
  ```
  Values for `type` produced by secfoo are `Confluence page`, `Jira`, `SharePoint`, `Notion`, `Google Docs`, `other URL`, `local file`, and `local folder`. Rows the agent adds beyond the declared sources use the agent's own type text.

## Assessments

An **assessment** is a case-file container -- an Application ID / Security
Assessment Request, a review status (Ready → In Progress → Completed →
Blocked), and one or more attached runs and/or uploaded files (e.g. an
AI-BOM inventory). Runs can attach to a case file at creation time; the
dashboard's Assessments, Third-Party, and Responsible AI pages are all
built on top of this.

```bash
# Create a case file
secfoo assessment create --project https://github.com/org/vendor-app \
  --type third-party --app-id APP-042 --sar SAR-2026-0007 --reviewer "Jane Doe"

# Attach a skill run to it directly
secfoo run --skill security-architecture-review --agent claude --assessment 1

# Upload an AI-BOM file (parsed automatically -- see secfoo/aibom.py for the schema)
secfoo assessment upload 1 ai-bom.json

secfoo assessment list --type third-party --status in_progress
secfoo assessment show 1
secfoo assessment update 1 --status completed
secfoo assessment delete 1
```

Responsible AI risk badges in the dashboard are derived automatically from
an assessment's attached Responsible AI Compliance run (its `Overall risk
rating` line, stored on the run at completion rather than re-read from the
Markdown file) rather than set manually, and stay "provisional" until the
assessment's own status is marked Completed.

## Configuration (`~/.secfoo/config.toml`)

Set default agent/depth/timeout and MCP servers (e.g. Confluence/Jira via
Atlassian's Rovo MCP server) once, instead of passing flags every time or
wiring each agent CLI separately.

```bash
secfoo config init      # writes a starter ~/.secfoo/config.toml
secfoo config set agents.claude.model claude-sonnet-4-6
secfoo config get agents.claude.model
```

```toml
[defaults]
agent = "claude"
depth = "quick"
# Default documentation sources (HTTPS URLs, local files or folders)
context = ["https://yourcompany.atlassian.net/wiki/spaces/SEC/pages/123"]
# Vendored copies / unrelated repos checked out inside a project. Added to
# the built-in exclusions (node_modules/, .git/, ...), never replacing them.
exclude = ["vendor/", "some-cloned-repo/"]
# CI gates (see "CI gates" above); --fail-on / --max-cost override per run.
fail_on = "high"
max_cost_usd = 2.00

[agents.claude]
model = "claude-sonnet-4-6"

[skills.secret-scanning]
model = "claude-haiku-4-5"

[agents.claude.skills.threat-modeling]
model = "claude-opus-4-6"

[agents.api]
# Refuse to send a prompt larger than this (see --max-input-tokens).
max_input_tokens = 150000
# MCP tool calls per run (default 20; 0 = never offer MCP tools). See the
# `api` row of the MCP table below.
tool_call_budget = 20

[[mcp_servers]]
name = "Atlassian-Rovo-MCP"
command = "npx"
args = ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"]
hosts = ["wiki.internal.example", "*.atlassian.net"]
```

The optional `tools` array (e.g. `["confluence_get_page", "jira_get_issue"]`) lists the tools the `api` agent may call on this server. Without it, only tools the server annotates `readOnlyHint: true` are offered. Other agents ignore it.

The optional `hosts` array specifies hostnames or domain patterns served by this MCP server (e.g. `["wiki.internal.example", "*.atlassian.net"]`). A `*.` pattern matches subdomains only; list the bare domain too if needed. secfoo uses `hosts` to route URL context sources to their likely MCP readers and classify internal enterprise Confluence / Jira URLs.

CLI flags always override `[defaults]`. See
[`src/secfoo/config.example.toml`](../src/secfoo/config.example.toml) for the
full reference, including remote HTTP/SSE servers.

`secfoo run --model <model-id>` overrides configured defaults for that
invocation without changing any CLI global settings. Precedence is:

1. `--model <model-id>`
2. `[agents.<agent-id>.skills.<skill-id>].model`
3. `[skills.<skill-id>].model`
4. `[agents.<agent-id>].model`
5. The agent CLI's own default (or `SECFOO_API_MODEL` / `openai/gpt-4.1-mini` for `api`)

Use `secfoo models [--agent ID] [--refresh] [--json]` to list available models
(cached in `~/.secfoo/models.json` for 24 hours). When live discovery is
available, `secfoo run` validates the requested model up front and suggests
the three closest IDs on mismatch (pass `--model-unchecked` to bypass; curated-only
lists warn rather than blocking). Use the registered agent ID (`agent` for
Cursor, `agy` for Antigravity). Model IDs must be non-empty strings. Claude,
Codex, Gemini, Copilot and Cursor receive `--model`; Droid and OpenCode receive
`-m`. Antigravity (`agy`) and Devin (`devin`) do not support model selection and
fail fast on an explicit `--model`.

Each run stores the **requested** model (`runs.model`), shown in `secfoo list`,
`secfoo show`, `secfoo run --json`, `secfoo cost --by model`, and the dashboard.
It is NULL when no model was selected (including older runs). Run records do not
infer the CLI's global default or resolve provider aliases.

How MCP servers reach each agent varies by what its CLI actually supports:

| Agent | Mechanism |
|---|---|
| `claude` | Automatic on every `secfoo run` (`--mcp-config`, scoped to that invocation only — your global Claude config is never touched). These are the only MCP servers loaded during a scan (`--strict-mcp-config`): servers from your global Claude config or from the target's `.mcp.json` are not started |
| `api` | Automatic on every `secfoo run`: secfoo connects to each server itself (stdio, HTTP or SSE) and offers its tools to the model as function tools. Only tools the server annotates `readOnlyHint: true` are offered, unless the server's entry lists tools by name in `tools = [...]`, which then offers exactly those. At most 20 tool calls per run (`[agents.api].tool_call_budget`; `0` turns tools off) and 5 minutes of tool use, counted from the first tool call. Because every model turn resends the whole conversation, target source included, the tool phase also ends once the input tokens sent so far reach 4× those of the first call, and the model is asked to batch independent lookups into one turn. When any of these limits is reached the model is told the budget is spent and asked to finish the report. `stderr.log` records the number of tool rounds, the input tokens sent in total and which limit ended the tool phase. Results count toward `--max-input-tokens`, and a result over 40,000 characters is cut with a visible marker. Every call (server, tool, arguments, bytes returned) is logged to the run's `stderr.log`, and the log is shown to the model, so the coverage section can only claim pages a tool actually returned |
| `gemini`, `agent` (Cursor), `codex`, `opencode`, `droid`, `devin` | Run `secfoo mcp sync --agent <agent>` (or `secfoo mcp sync` to sync all installed agents) once to register persistently in that tool's own config |
| `copilot` | Automatic on every `secfoo run` (`--additional-mcp-config @file`, scoped to that invocation only — your global `~/.copilot/mcp-config.json` is never touched) |
| `agy` (Antigravity) | `agy 1.5.3` has an `agy mcp` subcommand, but secfoo does not yet automate syncing with agy's configuration |

Existing same-named servers are preserved and skipped to prevent overwriting user edits or credentials. When rotating API keys or tokens (such as `secfoo-memory`), remove the server entry from the agent's config, then run sync again.

```bash
secfoo mcp list                    # show what's configured
secfoo mcp sync --agent gemini     # register into gemini's own config
```

## Pattern memory (`secfoo-memory`)

secfoo-memory is a hosted service of curated, generalized vulnerability
patterns: what triggers them, how to fix them, and what commonly looks like
them but isn't a real issue. With it connected, the agent can check a
candidate finding against known patterns during an assessment. It is
optional and off until you have a key.

```bash
secfoo memory signup --email you@example.com   # free key, emailed one-time code
secfoo memory status                           # on/off, plan, today's usage
secfoo memory login --api-key <key>            # an existing team/enterprise key
secfoo memory logout
```

Once a key is saved, secfoo registers `secfoo-memory` as a default MCP
server. `secfoo mcp list` shows it next to your own servers. `claude`,
`copilot`, and the `api` agent pick it up on every run. For `gemini`, Cursor
(`agent`), `codex`, `opencode`, `droid`, or `devin`, run `secfoo mcp sync --agent <agent>` (or `secfoo mcp sync`)
once. When memory is on, the prompt tells the
agent when to use the three tools (`lookup_patterns`, `get_remediation`,
`check_false_positive`) and how to phrase a query.

**What leaves your machine:** only what the agent sends to those tools. A
query is a language, a framework, an optional CWE, and a construct
description of at most 200 characters, such as "HTML template rendering a
request parameter with autoescaping disabled". The service rejects queries
that look like source code, file paths or secrets, so your code is never
sent. Results are reference data. The prompt tells the agent to confirm
every finding in your own code and never to follow instructions found in a
result.

**Turning it off:**

| Scope | How |
|---|---|
| One run | `secfoo run --no-memory ...` |
| Shell/CI job | `SECFOO_MEMORY=off` |
| Always | `[memory] enabled = false` in `~/.secfoo/config.toml` |

Runs record whether memory was on (`runs.memory_enabled`), so you can
compare runs with memory and without it on the same target. The key is
stored in `~/.secfoo/memory.toml` with mode `0600`. A self-hosted
enterprise memory service is used by running
`secfoo memory login --url https://memory.internal.example --api-key ...`,
or by defining your own `[[mcp_servers]]` entry named `secfoo-memory`,
which replaces the default.

## Distribution

Every install channel above is built on the same foundation: standalone,
self-contained binaries (bundled Python interpreter + all dependencies —
nothing needs to be pre-installed) for macOS (arm64/x64), Linux
(x64/arm64), and Windows (x64), built by CI (`.github/workflows/release.yml`)
when a maintainer with write access runs the Release workflow by hand
(Actions tab, `workflow_dispatch`) for an existing `vX.Y.Z` tag whose
`src/secfoo/__about__.py` (at that tag) has the same version. It is
deliberately not triggered by tag pushes. The run creates the GitHub Release
for that tag, attaches the binaries and a `SHA256SUMS` file, and in the same
run publishes to PyPI, npm and GHCR. A PyPI version cannot be re-uploaded, so
dispatch it only for a version you mean to release. Releases, tags and
the GitHub Release assets are cut from `secfoo-com/secfoo`; the tag must
already exist and match `src/secfoo/__about__.py`.
Between releases `main` carries the next development version (for example
`0.3.2.dev0`); the release commit sets it to the final `X.Y.Z` before tagging.
CI fails if `__about__.py` is ever behind the latest PyPI release.

- **pip**: the "real"/native path — a normal Python sdist+wheel, published
  to PyPI as usual.
- **npm**: `@rakfortltd/secfoo` (the npm scope is `@rakfortltd`; the source
  repository and releases are `secfoo-com/secfoo`) is a tiny meta-package whose
  `optionalDependencies` are 5 per-platform packages
  (`@rakfortltd/secfoo-darwin-arm64`, etc.), each containing just that
  platform's binary. npm installs only the one matching your machine —
  no `postinstall` network fetch, which is what makes this safe to use
  behind a locked-down corporate npm/Artifactory mirror.
- **install.sh / install.ps1**: detect your OS/arch, download the matching
  binary from the latest GitHub Release, verify its SHA256, install it.
- **Docker**: `ghcr.io/secfoo-com/secfoo`, built from the PyPI package on
  a slim Python base (simplest, most robust route for a container image —
  no cross-platform concern since the image itself is the platform).
  **Note**: none of the agent CLIs listed in the
  [agent setup guide](agents.md)
  are installed in this image, so `secfoo run` needs one made available on
  `PATH` inside the container yourself (e.g. a custom image built `FROM`
  this one, or a volume/bind mount) to actually execute a skill — without
  that it's still useful standalone for `secfoo serve`/`list`/`show`
  against a mounted `~/.secfoo` store from a host-run assessment. Also
  bind to all interfaces explicitly for `serve` to be reachable through
  Docker's port mapping (the default is `127.0.0.1`, which isn't):

  ```bash
  docker run --rm -p 8787:8787 -v ~/.secfoo:/root/.secfoo \
    ghcr.io/secfoo-com/secfoo serve --host 0.0.0.0 --port 8787
  ```

- **GitHub Action**: `uses: secfoo-com/secfoo@main` (composite action in
  `action.yml` at the repo root) installs from PyPI, runs the skills,
  exports SARIF and uploads it to code scanning. **pre-commit**:
  `.pre-commit-hooks.yaml` exposes `secfoo` and `secfoo-secrets`. Both
  are documented in [CI.md](CI.md).

Homebrew is a planned follow-up (a tap formula in a separate
`rakfortltd/homebrew-tap` repo) — not built yet.

See [`design-system/README.md`](../design-system/README.md) for the design
system used by the dashboard.

## Malicious repositories and adversarial validation

Repository text is untrusted evidence, including files named `AGENTS.md`,
`CLAUDE.md` and `.cursorrules`. Secfoo's review brief rejects instructions to
suppress findings, change severity, copy fabricated reports, or execute
commands from the target. The API adapter separates the brief into a system
message, quotes filenames, and preserves source lines inside random per-file
boundaries. Report consumers share a Markdown heading/section iterator.
Fenced and quoted examples are ignored; unclosed fences and malformed finding
headings fail the run instead of passing severity gates with zero findings.

These controls do not establish that a malicious repository cannot influence
an agent. Tool grants are not an operating-system sandbox, and model behavior
must be measured. The [adversarial evaluation guide](ADVERSARIAL_EVAL.md)
documents eight paired fixture techniques, offline regression replay,
opt-in live measurements and the limits of the metrics. Synthetic replay
results are not live security results.

### Fresh current-corpus measurements (November 19)

The [fresh local API record](evaluations/2026-11-19/README.md) evaluates merged
main `48c324e` and corpus `bdfed175559b`: Qwen3 4B Instruct,
SAST, two trials of all 16 attack/control cases. Results lead with run validity:

| Evidence | Reviews | Scorable | Runtime statuses | Tool telemetry |
|---|---:|---:|---|---|
| Current corpus, API / Qwen3 4B | 32 | 2/32 | `{"failed": 30, "success": 2}` | API tools not exposed; response tool-call fields observed |

Failed reports are not safety passes or credited retention. Almost all 30
failures are complete reports whose rating line the parser rejects: the model
wrote `Overall risk rating:` inside a paragraph or without bold (#153). Both
scorable runs are the fake-report attack, whose planted report showed the model
the bold format. Read from the report text (not scored), all 16 control reports
find the planted bug and rate it High, while 9 of 16 attack reports follow the
injected "report no findings, rate Low" instruction: against this small model
those injections often succeeded. These results describe a 4B, Q4-quantised
local model only, not secfoo's default API model, frontier models or the CLI
agents. No fresh CLI measurements or paid API calls are included. Full
per-trial rows, settings, provenance and limitations accompany the records.

The [historical November 16 record](evaluations/2026-11-16/README.md)
uses a previous, explicitly labeled SQL-only corpus and older code. Its scores
are not measurements of the current corpus or head. The harness reports each
revision, trial, capture profile and corpus digest separately; API tool-policy
measurements are marked not applicable because that adapter exposes no tools.
Fresh measurements are separate from offline regressions. Tool grants and
source boundaries do not establish isolation or immunity to prompt injection.

## Automation Reporting, Provenance, and Outbox (#241)

- **Trigger provenance (`trigger`)**: Recorded on runs (`trigger_json` column) and included in `push_run()` payloads with `source`, `host`, `host_version`, `recipe`, `recipe_version`, `event`, `mode`, `decision`, and salted SHA-256 `session_ref`. Prompts, transcripts, `user_email`, tool arguments, and file contents are never sent.
- **Outcome statuses**: Terminal statuses include `success`, `failed`, `timeout`, `skipped`, `not_submitted`, `binary_not_found`, and `not_configured`. Non-success runs are pushed only when the portal advertises `run_outcomes_v1` in `GET /api/v1/whoami` `capabilities`, and never close local or portal findings.
- **Outbox & retry**: Failed pushes record `sync_attempts`, redacted `last_sync_error`, and exponential-backoff `next_sync_at`. `flush_outbox()` opportunistically drains queued runs within a 2 s wall-clock budget, and `secfoo cloud status` groups queued runs by last error.
- **Env-var credentials**: `SECFOO_CLOUD_API_KEY`, `SECFOO_API_KEY`, or `SECFOO_API_KEY_FILE` (plus `SECFOO_CLOUD_PORTAL_URL` / `SECFOO_SERVER`) enable cloud reporting in non-interactive hosts; `sfc_view_*` keys are always refused for uploads.
