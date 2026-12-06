"""Deterministic fake agent adapter for CI self-tests (#108).

Hidden from `secfoo agents` and rejected by `get_adapter()` unless
`SECFOO_FAKE_AGENT=1` is set in the environment.
"""

from __future__ import annotations

import os
from pathlib import Path

from secfoo.agents.base import AgentAdapter, AgentResult

_DEFAULT_CLEAN_REPORT = (
    "# SAST Report\n\n"
    "## 1. Executive Summary\n\n"
    "No issues detected in the target.\n\n"
    "## 3. Findings Register\n\n"
    "| ID | Finding | Severity | CWE | Location |\n"
    "|---|---|---|---|---|\n"
)


class FakeAdapter(AgentAdapter):
    """Canned-report adapter enabled only when `SECFOO_FAKE_AGENT=1`."""

    name = "fake"
    binary = "fake"
    default_timeout_seconds = 60

    def is_available(self) -> bool:
        return os.environ.get("SECFOO_FAKE_AGENT") == "1"

    def build_command(self, prompt: str, *, workdir: Path) -> list[str]:
        return [self.binary]

    def run(
        self,
        prompt: str,
        *,
        workdir: Path,
        timeout: int | None = None,
        prev_commit: str | None = None,
    ) -> AgentResult:
        status = os.environ.get("SECFOO_FAKE_STATUS", "success").strip() or "success"
        raw_cost = os.environ.get("SECFOO_FAKE_COST_USD", "").strip()
        cost_usd = float(raw_cost) if raw_cost else None

        report = ""
        report_file = os.environ.get("SECFOO_FAKE_REPORT_FILE", "").strip()
        if report_file:
            report = Path(report_file).read_text(encoding="utf-8")
        elif os.environ.get("SECFOO_FAKE_REPORT"):
            report = os.environ["SECFOO_FAKE_REPORT"]
        elif status == "success":
            report = _DEFAULT_CLEAN_REPORT

        return AgentResult(
            agent=self.name,
            exit_code=0 if status == "success" else 1,
            stdout=report,
            stderr="" if status == "success" else f"fake failure ({status})",
            duration_seconds=0.01,
            timed_out=(status == "timeout"),
            status=status,
            raw_report=report,
            cost_usd=cost_usd,
        )
