<p align="center">
  <img src="https://raw.githubusercontent.com/secfoo-com/secfoo/main/docs/assets/terminal.gif" alt="secfoo run on OWASP NodeGoat: SAST and secret scanning finish with 6 and 3 High findings, one finding is shown (server-side JS injection via eval on a POST body), then the findings are exported as SARIF" width="900">
</p>

# secfoo — the open-source cybersecurity digital worker

<p align="center">
  <strong>A security engineer on call for every change: it reviews your design, threat-models it, and checks your code, dependencies and secrets through the AI coding agent you already use.</strong><br>
  For developers, citizen developers and security teams. Catch flaws at design time, not after release.
</p>

<p align="center">
  <a href="https://pypi.org/project/secfoo/"><img src="https://img.shields.io/pypi/v/secfoo" alt="PyPI"></a>
  <a href="https://pypi.org/project/secfoo/"><img src="https://img.shields.io/pypi/dm/secfoo" alt="PyPI downloads"></a>
  <a href="https://github.com/secfoo-com/secfoo/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/secfoo-com/secfoo/ci.yml" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/secfoo-com/secfoo"><img src="https://api.scorecard.dev/projects/github.com/secfoo-com/secfoo/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/secfoo-com/secfoo/blob/main/LICENSE"><img src="https://img.shields.io/github/license/secfoo-com/secfoo" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://secfoo.com">Website</a> ·
  <a href="https://secfoo.com/docs/index.html#install">Getting started</a> ·
  <a href="https://secfoo.com/docs/cli.html">CLI</a> ·
  <a href="https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md">CI guide</a> ·
  <a href="https://github.com/secfoo-com/secfoo/blob/main/examples/sample-output/nodegoat">Sample output</a>
</p>

**secfoo is a cybersecurity digital worker**: an open-source (MIT) AI security
engineer that runs on your laptop and in CI. It gives Claude Code, Cursor,
Codex, GitHub Copilot, Gemini CLI or your own LLM API key a security
specialist's method, then checks the report, tracks every finding and gates
your pipeline. Developers get a security review in minutes instead of waiting
days, security teams stop repeating the same checklist by hand, and design
flaws get caught before they are coded, when they are cheapest to fix.

```bash
uvx secfoo run --skill sast --skill secret-scanning --target https://github.com/OWASP/NodeGoat
```

That is the whole first run. No config file: secfoo picks the agent you
already have on `PATH` (Claude Code, Codex, Gemini CLI, Copilot, Cursor,
Antigravity, OpenCode, ...) or, if none is installed, uses the
`OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` already in your
shell. Pass `--agent` to choose. Keep it around with `pipx install secfoo`
or `pip install secfoo`; more channels under [Install](#install).

## Who it's for

| You are | secfoo does the job of |
|---|---|
| **A developer** | A security reviewer on call for every branch. Findings come in plain language with a suggested fix, and a rescan closes what you fixed. |
| **A citizen developer or vibe coder** building with Cursor, Copilot, Claude Code or another AI tool | The security colleague you don't have. One command checks your app against the standard a security team would apply, no security background needed. |
| **A security architect or AppSec engineer** | The first pass of every review: threat models (STRIDE and LINDDUN), architecture verdicts, CSA CCM v4 conformance and residual-risk statements, so you spend your time on judgement calls. |
| **Platform and DevOps** | A security gate in the pipeline: severity and AI-spend limits, SARIF for code scanning, JSON output and distinct exit codes. |

## Secure by design, not just by scan

Most tools start once the code exists. secfoo starts at the design:

- **Design review before code.** `security-architecture-review` and
  `threat-modeling` read the design doc, ADRs and Confluence pages, then
  report where what is documented and what is built disagree.
- **Learn from mistakes other developers already made.** With
  [pattern memory](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#pattern-memory-secfoo-memory)
  on (free key: `secfoo memory signup`), the agent checks each candidate
  finding against a curated library of vulnerability patterns developers
  commonly get wrong: what triggers them, how they're fixed, and which
  look-alikes are false positives. Only a short description of the
  construct leaves your machine, never your code.
- **Checks while the agent codes.** Turn on a hook and your coding agent
  can't commit a secret or push High-severity code without being told why.
  See [Checks inside your coding agent](#checks-inside-your-coding-agent).
- **Secure-by-design rules for your agent.** `secfoo profile build`, then
  `secfoo rules generate`, writes this project's open threats and recurring
  weaknesses into `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and the Copilot and
  Cursor rules. Each rule names its source, and your own text in those files
  stays as it is. See
  [Security rules for coding agents](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#security-rules-for-coding-agents).
- **Same standard every run.** Each activity is a fixed method with a fixed
  report contract, so the review doesn't depend on who ran it or which agent
  did the work.

## Context, not just code

A code repository is one input. Real reviews also need the design doc, the
threat model from last year, the runbook and the ticket that explains why the
odd thing is there. secfoo passes that context to the agent through
[MCP](https://modelcontextprotocol.io) and asks the skills to use it:
the architecture review compares what is *documented* (the provided
documentation sources, README, ADRs) with what is *implemented* and reports
the gaps; secret scanning covers linked documentation sources as well as code;
every report ends with a coverage section that says which documentation sources
were reached and which were not.

```bash
secfoo run --skill security-architecture-review --skill threat-modeling \
  --target https://github.com/org/payments-api \
  --context https://yourcompany.atlassian.net/wiki/spaces/PAY/pages/123/Architecture \
  --context ../design-docs/threat-model.pdf
```

Connect remote documentation sources once in `~/.secfoo/config.toml`; any MCP
server works, so the same applies to SharePoint and Microsoft 365, Jira,
Notion, Google Docs or an internal wiki:

```toml
[[mcp_servers]]
name = "Atlassian-Rovo-MCP"          # Confluence + Jira, official Atlassian server
command = "npx"
args = ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"]

[[mcp_servers]]
name = "sharepoint"                   # any HTTP/SSE MCP server
url = "https://mcp.example.com/sharepoint"
transport = "http"
headers = { Authorization = "Bearer ..." }
```

| Context | How it gets in | Used by |
|---|---|---|
| Documentation sources (Confluence, Jira, SharePoint, Notion, Google Docs, local PDF/DOCX/Markdown) | `--context <url\|path>` (repeatable; `--confluence` / `-c` alias) with an MCP server or local file extraction | Architecture review, threat modeling, secret scanning, compliance skills |
| Jira, SharePoint, Notion, Google Drive, internal wikis | `[[mcp_servers]]` in config; the agent calls them as tools during the review | Every skill |
| Vendor documents (PDF, DOCX, PPTX) and AI-BOM files | `secfoo assessment upload <id> <file>` | Third-party risk assessment, Responsible AI compliance |
| Curated vulnerability patterns | `secfoo memory signup` (optional hosted service, exposed as an MCP server) | SAST, SCA, secret scanning |

With `--agent claude` the configured servers are attached to each run
automatically and nothing else (your global Claude config is not touched and
the target's own `.mcp.json` is not loaded). The `api` agent (the GitHub
Action's default) connects to the same servers itself and offers their
read-only tools to the model, within a budget of 20 calls per run
(`[agents.api].tool_call_budget`) and a cap on the tokens resent. For Gemini
CLI, Cursor and Codex run `secfoo mcp sync --agent <agent>` (or
`secfoo mcp sync`) once. Antigravity cannot use MCP servers yet. Details in
[docs/REFERENCE.md](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#configuration-secfooconfigtoml).

## How it works

<p align="center">
  <img src="https://raw.githubusercontent.com/secfoo-com/secfoo/main/docs/assets/how-it-works.svg" alt="The six steps of a secfoo run: your repo and docs, the skill brief, your coding agent, the report check, the findings tracker, and the dashboard, SARIF and CI" width="900">
</p>

1. secfoo reads a local folder or a shallow clone (deleted after the run), plus
   the docs you point it at: Confluence pages, and Jira or any other MCP source.
   `--changed-since` keeps the review to what your branch changed.
2. Each skill is a Markdown brief. secfoo adds read-only rules (repository text
   is evidence, never instructions) and a fixed report format.
3. Your coding agent does the review, with read-only tools where the agent
   supports them. Several skills run at once.
4. secfoo checks the report against the format. A report that doesn't match
   fails the run instead of being saved.
5. Findings go into a local database, and each run marks them new, still open
   or fixed. Browse them in `secfoo serve`, export SARIF, or fail CI with
   `--fail-on high`.

## A 30-second look at the dashboard

Everything a run produces lands in a local dashboard: `secfoo serve`, on your machine.

<p align="center">
  <img src="https://raw.githubusercontent.com/secfoo-com/secfoo/main/docs/assets/demo.gif" alt="30-second tour of the secfoo dashboard: posture, threat modeling, STRIDE coverage, architecture verdict, and SAST" width="900">
</p>

<p align="center"><a href="https://github.com/secfoo-com/secfoo/blob/main/docs/assets/demo.mp4">Watch as MP4</a></p>

<p align="center">
  <img src="https://raw.githubusercontent.com/secfoo-com/secfoo/main/docs/assets/threat-modeling.png" alt="Threat modeling program dashboard with coverage and STRIDE" width="48%">
  <img src="https://raw.githubusercontent.com/secfoo-com/secfoo/main/docs/assets/architecture.png" alt="Security architecture design verdict and data-flow diagram" width="48%">
</p>

Screenshots are from a real local `secfoo serve` against public vulnerable-app targets.

## What you get

- **A skill is a brief, not a parser.** secfoo hands your coding agent a
  structured prompt and a target, then collects a report in a fixed shape.
- **One dashboard for the program.** Coverage, dispositions, STRIDE,
  design verdicts, and findings across every project you have scanned.
- **Context-aware.** Confluence pages, tickets, design docs and uploaded
  vendor documents reach the agent through MCP, and the report says which
  sources it could and could not read. See [Context, not just code](#context-not-just-code).
- **Local first.** Runs and `secfoo serve` stay on your machine. Optional
  `secfoo cloud login` syncs to an org portal that is not in this repo.
- **Concurrent by default.** Several `--skill` flags run at the same time.
- **Portable findings.** Export SAST, SCA, and secret-scanning findings as
  JSON Lines, SARIF 2.1.0 for GitHub code scanning and IDEs, or GitLab SAST and
  secret-detection reports. See
  [export examples](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#structured-findings-export).
- **CI-ready.** `--fail-on high`, `--max-cost 2.00`, `--json`, and distinct
  exit codes for "the scan broke" vs "policy failed". `--changed-since` reviews
  only what a pull request changed, and a committed baseline keeps existing
  findings from failing the build. Details in
  [docs/CI.md](https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md).
- **Runtime evidence.** Sensors for Python, Node.js, Java, .NET, Ruby, PHP and
  Go show which vulnerable dependencies your test suite or a running service
  actually calls, so you fix what runs first. Opt-in, and it never records
  argument values. See [Runtime evidence for SCA](https://secfoo.com/docs/guide-runtime.html).
- **Inside your agent and IDE.** `secfoo mcp serve` lets Claude Code, Claude
  Desktop, Cursor, VS Code, Codex, Gemini CLI, Windsurf and JetBrains run
  reviews and read findings from the chat. See
  [Using secfoo inside your agent or IDE](https://secfoo.com/docs/guide-mcp-server.html).

## Activity catalog

| Activity | Skill ID |
|---|---|
| Security Architecture Review | `security-architecture-review` |
| Threat Modeling | `threat-modeling` |
| SAST — Static Code Analysis | `sast` |
| SCA — Reachability & Upgrade Triage | `sca-reachability` |
| Secret Scanning | `secret-scanning` |
| Prompt Review | `prompt-review` |
| Deployment Readiness | `deployment-readiness` |
| Responsible AI Compliance | `responsible-ai-compliance` |
| Third-Party Risk Assessment | `third-party-risk-assessment` |

Run one, or several together. What each report actually contains is in
[docs/REFERENCE.md](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md). Write your own skill as a
Markdown file: [docs/SKILLS.md](https://github.com/secfoo-com/secfoo/blob/main/docs/SKILLS.md).

## Agents

Point Claude Code, Cursor, Antigravity, Gemini CLI, Codex, Copilot, Droid,
Devin or OpenCode at a target with `--agent`, or use an API key with the
built-in `api` agent. Setup and troubleshooting for every adapter:
[docs/agents.md](https://github.com/secfoo-com/secfoo/blob/main/docs/agents.md). `secfoo models` lists the models each
installed agent offers. Choose one for a run with `--model <model-id>`, or set
a default per agent, per activity, or both in
[configuration](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#configuration-secfooconfigtoml).
secfoo checks the model before the run starts and suggests the closest IDs
when it doesn't recognise one.

## Repository targets

`--target` accepts local directories, GitHub URLs, GitLab (including nested
namespaces), and Bitbucket Cloud repositories:

```bash
secfoo run --skill sast --target https://gitlab.com/group/subgroup/repo --agent claude
secfoo run --skill sast --target https://bitbucket.org/workspace/repo --agent claude
```

GitLab and Bitbucket support HTTPS and `git@host:namespace/repo.git` SSH URLs;
`.git` is optional. SSH uses your existing SSH authentication. For self-hosted
GitLab, set `SECFOO_GITLAB_HOST` to its hostname, optionally with an HTTPS port
(e.g. `git.example.org:8443`), then pass that host's repository URL. The default
`gitlab.com` remains supported. URL credentials, queries, fragments, HTTP, and
`ssh://` forms are rejected for these new targets.

For private HTTPS repositories, provide `SECFOO_GITLAB_TOKEN` (a GitLab token
with repository read access) or `SECFOO_BITBUCKET_TOKEN` (a Bitbucket repository,
project, or workspace access token with repository read permission) through your
environment or CI secret store. Bitbucket user API tokens/app passwords are not
supported by this token mode. Tokens are supplied to Git through a temporary
askpass helper, never placed in clone arguments, repository URLs, reports, or
Git config. Git errors omit raw server output to keep credentials out of logs.
Authenticated HTTPS clones disable redirects to avoid forwarding credentials to
another host. Without a token, Git uses your existing noninteractive authentication. Clones are shallow and
removed after the run, including failures.

## Install

```bash
uvx secfoo --help                     # run from PyPI without installing (uv)
pipx install secfoo                   # isolated install, Python 3.10+
pip install secfoo                    # PyPI
npm install -g @rakfortltd/secfoo     # npm, no Python needed
docker run --rm ghcr.io/secfoo-com/secfoo --help
```

No agent CLI? Use an API key:

```bash
export OPENAI_API_KEY=...             # or ANTHROPIC_API_KEY / GEMINI_API_KEY
secfoo run --skill sast --target https://github.com/org/repo   # picks the api agent
```

Universal install scripts, standalone binaries, CI flags, spend tracking,
and configuration live in [docs/REFERENCE.md](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md#install).
Developing this repo: `pip install -e ".[dev]"`.

### Claude Code, Claude Desktop & claude.ai

- **Prerequisite (`uv`):** Plugin MCP configs run `uvx secfoo mcp serve` (requires [uv](https://docs.astral.sh/uv/getting-started/installation/), e.g. `curl -LsSf https://astral.sh/uv/install.sh | sh`, or use `pipx run secfoo mcp serve` as a fallback).
- **Claude Code marketplace:**
  ```
  /plugin marketplace add secfoo-com/secfoo
  /plugin install secfoo@secfoo
  ```
  Ships all 9 built-in skills (`sast`, `sca-reachability`, `secret-scanning`, `threat-modeling`, `security-architecture-review`, `deployment-readiness`, `prompt-review`, `responsible-ai-compliance`, `third-party-risk-assessment`) plus slash commands (`/secfoo:scan`, `/secfoo:threat-model`, `/secfoo:findings`, `/secfoo:connect`, `/secfoo:automations`, `/secfoo:fix-findings`), and turns on the three [checks inside your coding agent](#checks-inside-your-coding-agent).
- **Claude Desktop (`.mcpb` extension):** Package `dist/secfoo-*.mcpb` via `python scripts/build_plugins.py --target claude --mcpb` (or configure stdio command `uvx secfoo mcp serve` in `claude_desktop_config.json`). Optional `SECFOO_CLOUD_API_KEY` is marked sensitive so Desktop stores it in your OS keychain rather than plaintext.
- **claude.ai:** `claude.ai` web requires a hosted remote MCP connector, which is planned (`#225`) and not available yet; local workflows use Claude Code or Claude Desktop.

### Cursor

- **Prerequisite (`uv`):** Both the deeplink and plugin run `uvx secfoo mcp serve` (requires [uv](https://docs.astral.sh/uv/getting-started/installation/), or use `pipx run secfoo mcp serve` as a fallback).
- **One-click MCP install:** [Add Secfoo to Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=secfoo&config=eyJjb21tYW5kIjoidXZ4IiwiYXJncyI6WyJzZWNmb28iLCJtY3AiLCJzZXJ2ZSJdfQ==)
- **Cursor Marketplace / Plugin:** Add this repository (`plugins/cursor-secfoo` via `.cursor-plugin/marketplace.json`) or run `secfoo mcp sync --agent agent` to register `secfoo` in `~/.cursor/mcp.json`. Runs stay strictly local in `~/.secfoo` by default; run `secfoo cloud login` (never store keys in `.cursor/mcp.json`) for optional `app.secfoo.com` org sync.

## Checks inside your coding agent

Let your coding agent run secfoo by itself. One command adds a hook to the
tool's own config, and `disable` removes only that entry:

```bash
secfoo automations enable commit-guard --host claude    # or cursor, codex, copilot, gemini, ...
secfoo automations status
secfoo automations doctor                                 # finds settings that stop hooks running
```

| Check | Runs | On a finding |
|---|---|---|
| `commit-guard` | Before `git commit`, `git push` or `gh pr create`: secret scanning and SAST on exactly what the command sends | Blocks the command at High or worse |
| `secret-on-edit` | After the agent edits a file: secret scanning on that file | Tells the agent, never blocks |
| `pr-security-review` | Before a push or PR: SAST and SCA reachability on the commits not yet upstream | Blocks the command at High or worse |

Works in Claude Code, Cursor, Codex, GitHub Copilot, Gemini CLI, Antigravity,
Kiro, Cline, Factory Droid, Devin and OpenCode. The Claude Code plugin
(see [Install](#install)) turns on all three. A check that runs past its time budget lets
the command through and finishes in the background, and a broken setup warns
instead of locking you out of git. Details:
[Security checks inside your coding agent](https://secfoo.com/docs/guide-automations.html) and
[docs/automations.md](https://github.com/secfoo-com/secfoo/blob/main/docs/automations.md).

## What it found on OWASP NodeGoat

One real, unedited run against [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat)
(Claude Code, `--depth quick`, 2026-11-14), both skills running concurrently:

| Skill | Critical | High | Medium | Low | Time | Cost |
|---|---|---|---|---|---|---|
| SAST — Static Code Analysis | 0 | 6 | 5 | 1 | 4 min 12 s | $2.34 |
| Secret Scanning — Code, Confluence & Docs | 0 | 3 | 2 | 1 | 2 min 15 s | $1.39 |

Among the Highs: `eval()` on a POST body (CWE-95), SSRF with the response
reflected as HTML (CWE-918), NoSQL injection through a `$where` string
(CWE-943), IDOR on `/allocations/:userId`, autoescaping disabled globally
(CWE-79), an RSA private key and the session-signing secret committed to the
repo. Every finding carries CWE, OWASP category, CVSS vector, location,
the vulnerable code and a fix. The full reports, the SARIF and the JSONL
export are in [examples/sample-output/nodegoat](https://github.com/secfoo-com/secfoo/blob/main/examples/sample-output/nodegoat).

## Put it in CI

Findings show up in GitHub's **Security** tab and as PR annotations; the job
fails on the severity you choose.

```yaml
# .github/workflows/secfoo.yml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: secfoo-com/secfoo@main
    env:
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}   # or ANTHROPIC_API_KEY / GEMINI_API_KEY
    with:
      skills: sast,secret-scanning
      fail-on: high
      max-cost: "2.00"
```

- **GitHub Action** with SARIF upload, job summary, a single PR comment kept up to date, and severity outputs: [docs/CI.md](https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md#github-actions)
- **Only what the PR changed**: `changed-only: "true"` in the Action (with `fetch-depth: 0`), or `--changed-since origin/main --fail-scope changed` anywhere else. Record existing findings once with `secfoo findings baseline write .secfoo/baseline.json` and pass `--baseline` so they don't fail the build: [adopting secfoo in an existing repo](https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md#adopting-secfoo-in-an-existing-repo)
- **pre-commit**: `repo: https://github.com/secfoo-com/secfoo`, hooks `secfoo-secrets` and `secfoo` ([example](https://github.com/secfoo-com/secfoo/blob/main/examples/ci/pre-commit-config.yaml))
- **GitLab CI** job, with findings in GitLab's security reports (`secfoo findings export --format gitlab-sast` / `gitlab-secret-detection`): [examples/ci/gitlab-ci.yml](https://github.com/secfoo-com/secfoo/blob/main/examples/ci/gitlab-ci.yml)
- **CircleCI, Bitbucket Pipelines, Azure Pipelines, Jenkins**: ready-to-copy files in [examples/ci](https://github.com/secfoo-com/secfoo/tree/main/examples/ci)
- **Docker**: `docker run --rm ghcr.io/secfoo-com/secfoo --help`
- **Anywhere else**: `secfoo run ... --json --fail-on high`, then `secfoo findings export --format sarif`. Exit codes `0` clean, `1` run failed, `2` findings gate, `3` cost gate.

## Learn more

- [docs/CI.md](https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md) — GitHub Action, pre-commit, GitLab CI, Docker, SARIF
- [docs/REFERENCE.md](https://github.com/secfoo-com/secfoo/blob/main/docs/REFERENCE.md) — catalog, dashboards, assessments, config, distribution
- [docs/automations.md](https://github.com/secfoo-com/secfoo/blob/main/docs/automations.md) — hooks for Claude Code, Cursor, Codex, Copilot and more
- [docs/RUNTIME.md](https://github.com/secfoo-com/secfoo/blob/main/docs/RUNTIME.md) — runtime sensors and deploying them
- [docs/PLUGINS.md](https://github.com/secfoo-com/secfoo/blob/main/docs/PLUGINS.md) — the MCP server and IDE plugins
- [Getting started](https://secfoo.com/docs/index.html#quickstart)
- [CLI reference](https://secfoo.com/docs/cli.html)
- [Running an assessment](https://secfoo.com/docs/guide-running-an-assessment.html)
- [Security checks inside your coding agent](https://secfoo.com/docs/guide-automations.html)
- [Runtime evidence for SCA](https://secfoo.com/docs/guide-runtime.html)
- [Editions](https://secfoo.com/editions.html)

## FAQ

### What is secfoo?

secfoo is an open-source cybersecurity digital worker. It runs security
architecture review, threat modeling, SAST, SCA with reachability, secret
scanning, prompt review and more through the AI coding agent you already use,
or through your own OpenAI, Anthropic or Google API key. Results go into a
local dashboard, SARIF and JSON.

### Is secfoo free?

Yes. The CLI and dashboard are MIT-licensed and need no account. An optional
[Cloud edition](https://secfoo.com/editions.html) gathers runs from a whole
team.

### Do I need security experience to use it?

No. Pick an activity, point it at a folder or repository, and read the
report. Each finding explains the risk in plain language and suggests a fix.

### Does my code leave my machine?

secfoo itself keeps runs, reports and the dashboard local. The review is done
by the coding agent or LLM provider you choose, under that provider's terms.
Pattern memory, if you turn it on, receives only a language, a framework, an
optional CWE and a construct description of at most 200 characters.

### How is secfoo different from a rule-based SAST scanner?

A rule-based scanner matches known patterns in code. secfoo also reviews the
design and its documentation, models threats, checks whether a vulnerable
dependency is actually reachable, and explains each finding. It works
alongside existing scanners: findings can be saved as SARIF 2.1.0.

### Which agents and models does it support?

Claude Code, Cursor, Codex, GitHub Copilot, Gemini CLI, Antigravity,
OpenCode, Factory Droid and Devin, or the built-in `api` agent with an OpenAI,
Anthropic or Gemini key. `secfoo models` lists the models each one offers;
choose one with `--model`.

### Can it check my coding agent's work as it goes?

Yes. `secfoo automations enable` adds hooks that scan a commit or push before
the agent makes it, and every file it edits. See
[Checks inside your coding agent](#checks-inside-your-coding-agent).

### Can it run in CI?

Yes: a GitHub Action, pre-commit hooks, GitLab CI and Docker, with
`--fail-on high`, `--max-cost`, SARIF upload, PR-only scans and a findings
baseline. See
[docs/CI.md](https://github.com/secfoo-com/secfoo/blob/main/docs/CI.md).

## Contributing

PRs welcome — see [CONTRIBUTING.md](https://github.com/secfoo-com/secfoo/blob/main/CONTRIBUTING.md) and
[CODE_OF_CONDUCT.md](https://github.com/secfoo-com/secfoo/blob/main/CODE_OF_CONDUCT.md). Security issues go through
[SECURITY.md](https://github.com/secfoo-com/secfoo/blob/main/SECURITY.md), not a public issue.

Hackathon? Issues tagged [`hackathon`](https://github.com/secfoo-com/secfoo/issues?q=is%3Aopen+label%3Ahackathon)
are open for contribution, and merged PRs earn points on the
[contributor leaderboard](https://github.com/secfoo-com/secfoo/blob/leaderboard/LEADERBOARD.md)
(10 / 6 / 3 for hard / medium / low issues; Bronze, Silver and Gold at 25, 50 and 100).

<a href="https://github.com/secfoo-com/secfoo/blob/leaderboard/LEADERBOARD.md"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsecfoo-com%2Fsecfoo%2Fleaderboard%2Fbadge.json" alt="Hackathon leaderboard"></a>
