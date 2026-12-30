"""GitHub Copilot CLI adapter.

Binary is `copilot` (npm package `@github/copilot`, GA since Feb 2026) --
not the older `gh copilot` GitHub CLI extension, which is now just a thin
wrapper that shells out to this same binary. Flags verified against a real
`copilot --help` (Sep 2026, CLI version 1.0.86); the CLI ships updates
often and flags have already drifted once (the pre-GA `gh copilot`
extension used different flags entirely), so re-verify before trusting an
older doc.

`--allow-all-tools` is not a convenience flag here -- `copilot --help`
states it directly: "required for non-interactive mode." Without it, `-p`
just hangs waiting for a permission prompt that can never be answered
non-interactively.

Deliberately does NOT pass `--allow-all-paths` or `--allow-all-urls` (both
folded into the broader `--allow-all`/`--yolo` flags) -- a read-only
security review only needs to read files already inside the target
workdir and never needs unrestricted filesystem or network access.
`--allow-all-tools` alone still lets the model use tools like `write`
without a prompt, but secfoo's prompts are read-only reviews by
instruction, not by sandboxing, matching the same trust level the other
adapters accept (none of claude.py/cursor.py/gemini.py/antigravity.py
sandbox writes at the OS level either).

`--output-format json` (JSONL events) replaces the earlier `-s` plain-text
mode. SECFOO-10 E2E (Sep 2026, CLI 1.0.89) showed the quirk below is
worse than cosmetic: the built-in scanner runs as a *subagent*
("security-review") and in text mode its output streams to stdout
concurrently with the main answer, interleaving mid-line (e.g.
"**Severity:# Secret LOW Scanning Report") and corrupting the report.
`--stream off` stops the interleaving but renders Markdown to plain text,
dropping the headings the report parsers need. In JSONL every subagent
event carries an `agentId`, so `extract_report()` takes the last
non-empty `assistant.message` without one -- the main agent's final
answer, clean and in raw Markdown. The history below is kept for context;
the `strip_preamble()` fallback it describes is still correct but no
longer needed for Copilot.

CONFIRMED QUIRK (reproduced twice, Sep 2026 -- once on a casual prompt,
once on a real `secfoo run --skill sast --agent copilot` end-to-end run):
this CLI unpromptedly auto-invokes its own built-in security-scanning
tool first, emitting a "## Security Findings" / "### Alert N" block (plus
its own Remediation Roadmap) *before* going on to separately produce the
skill's actual requested Markdown contract. The result is a report.md
roughly double the length it should be, with the required content
duplicated in two different shapes back-to-back.

This is cosmetic, not a data-integrity bug -- confirmed directly against
report/sast.py's real parser: `extract_findings_register_rows()` finds
the genuine "## 3. Findings Register" section by name regardless of what
precedes it, and `count_severities()`'s `### [SEVERITY]` pattern only
matches the compliant second half (Copilot's own native Alert format
uses plain "Severity: CRITICAL" text, no brackets), so the SAST Findings
Register and dashboard severity counts both come out correct. The actual
casualty was `report/markdown.py`'s `strip_preamble()`: it assumed every
agent emits a single top-level `# <Skill> Report` heading to anchor on,
but Copilot's output never uses a single `#` anywhere (every heading is
`##`/`###`), so the preamble-stripping regex found nothing to anchor on
and left the whole duplicated block in place. Fixed there (not here) by
adding a fallback anchor on "## 1. Executive Summary" -- every skill's
contract requires that as its first numbered section regardless of
which agent is running it, so it's a safe, skill-agnostic backstop for
any agent that skips the title outright. Verified against this exact
captured report: 713 lines / 29396 chars down to 281 / 14442, landing
exactly on the real content with no pollution left. No attempt was made
to suppress Copilot's native tool from firing in the first place (e.g.
via `--deny-tool`) -- the tool/skill name isn't known and guessing at it
without being able to verify the guess isn't worth the risk; cutting the
resulting preamble downstream is the safer fix.

VERIFIED against the real CLI 1.0.117 on 2026-11-28 (Windows): the flags
below still exist, piped stdin still works, and `--output-format json` is
still one JSON object per line with the final answer in an
`assistant.message` event. 1.0.117 also supports `--usage-output-file`,
which writes per-model token counts to a JSON file; the JSONL stream only
reports `prompt_tokens` and premium requests, not output tokens, so the
adapter reads that file to fill in `Usage`. The CLI bills Copilot plans in
premium requests / AI credits, not dollars, so `cost_usd` stays None rather
than pretending one premium request equals one dollar.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from secfoo.agents.base import AgentAdapter, AgentResult, Usage
from secfoo.agents.models import (
    ModelInfo,
    parse_plain_model_lines,
    run_cli_models_command,
)
from secfoo.mcp import effective_servers, write_copilot_mcp_config
from secfoo.settings import load_config


class CopilotAdapter(AgentAdapter):
    name = "copilot"
    binary = "copilot"
    default_timeout_seconds = 1800
    model_flag = "--model"
    # Piped stdin instead of `-p <prompt>`: on Windows `copilot` is a `.bat`
    # shim, and cmd.exe cut a `-p` prompt off at its first newline
    # (reproduced Sep 2026, CLI 1.0.89). With stdin piped and no `-p`, the
    # CLI still runs one non-interactive turn and exits.
    prompt_via_stdin = True
    curated_models = (
        ModelInfo(id="claude-sonnet-4.5", display_name="Claude Sonnet 4.5", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gpt-5", display_name="GPT-5", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gpt-4.1", display_name="GPT-4.1", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="o4-mini", display_name="o4-mini", source="curated", verified_at="2026-11-29"),
    )

    def list_models(self) -> list[ModelInfo]:
        stdout = run_cli_models_command(self.binary, ["models"])
        if stdout:
            parsed = parse_plain_model_lines(stdout, source="cli")
            if parsed:
                return parsed
        return list(self.curated_models)

    # Kept so scripts/record_agent.py can store the exact usage payload the
    # CLI wrote, alongside stdout/stderr, in the real-transcript fixture.
    last_usage_payload: dict | None = None

    _usage_dir: Path | None = None

    def _usage_path(self) -> Path:
        # A private directory (mkdtemp: 0700, unpredictable name) per run, not
        # a guessable name in the shared temp dir: another local user could
        # pre-create that name as a symlink and have the CLI overwrite the
        # file it points to. One directory per adapter instance also keeps
        # concurrent assessments from overwriting each other's token counts.
        if self._usage_dir is None:
            self._usage_dir = Path(tempfile.mkdtemp(prefix="secfoo-copilot-"))
        return self._usage_dir / "usage.json"

    def build_command(self, prompt: str, *, workdir: Path) -> list[str]:
        cmd = [
            self.binary,
            *self.model_arguments(),
            "--output-format",
            "json",
            "--allow-all-tools",
            "--usage-output-file",
            str(self._usage_path()),
        ]
        mcp_servers = effective_servers(load_config().mcp_servers)
        mcp_config_path = write_copilot_mcp_config(mcp_servers)
        if mcp_config_path is not None:
            cmd.extend(["--additional-mcp-config", f"@{mcp_config_path}"])
        return cmd

    @staticmethod
    def usage_from_payload(payload: object) -> Usage:
        """Token counts from Copilot's `--usage-output-file` JSON (1.0.117).

        `tokenDetails.input` excludes cached tokens; secfoo's `input_tokens`
        column is the full prompt cost, so add cache read + write. A missing
        or malformed field stays None (unknown), never 0.
        """
        if not isinstance(payload, dict):
            return Usage()
        details = payload.get("tokenDetails")
        if not isinstance(details, dict):
            return Usage()

        def _count(key: str) -> int | None:
            value = details.get(key)
            count = value.get("tokenCount") if isinstance(value, dict) else None
            return count if isinstance(count, int) and not isinstance(count, bool) else None

        counts = [_count("input"), _count("cache_read"), _count("cache_write")]
        input_tokens = sum(counts) if all(count is not None for count in counts) else None
        return Usage(input_tokens=input_tokens, output_tokens=_count("output"))

    def run(
        self, prompt: str, *, workdir: Path, timeout: int | None = None, prev_commit: str | None = None
    ) -> AgentResult:
        usage_path = self._usage_path()
        usage_path.unlink(missing_ok=True)
        result = super().run(prompt, workdir=workdir, timeout=timeout, prev_commit=prev_commit)
        payload: object = None
        try:
            if usage_path.is_file():
                payload = json.loads(usage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = None
        finally:
            usage_path.unlink(missing_ok=True)
            if self._usage_dir is not None:
                shutil.rmtree(self._usage_dir, ignore_errors=True)
                self._usage_dir = None

        if isinstance(payload, dict):
            self.last_usage_payload = payload
            usage = self.usage_from_payload(payload)
            if result.input_tokens is None:
                result.input_tokens = usage.input_tokens
            if result.output_tokens is None:
                result.output_tokens = usage.output_tokens
        return result

    def extract_report(self, stdout: str) -> str:
        report = None
        # Not splitlines(): JSON may hold a raw U+2028 or U+0085, which is no line end.
        for line in stdout.split("\n"):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or event.get("type") != "assistant.message" or "agentId" in event:
                continue
            content = (event.get("data") or {}).get("content")
            if content:
                report = content
        # Not JSONL at all (e.g. an older CLI ignoring the flag): stdout is
        # the answer itself, as in the old `-s` mode.
        return report if report is not None else stdout
