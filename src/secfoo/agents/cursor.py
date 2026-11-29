"""Cursor CLI adapter.

KNOWN ISSUE (as of Aug 2026): the `agent -p` headless/print mode has a
documented bug where it can hang indefinitely and never return
(https://forum.cursor.com/t/cursor-agent-p-print-headless-mode-hangs-indefinitely-and-never-returns/150246).
Do not remove or loosen the hard timeout in AgentAdapter.run() for this
adapter — it is the only thing standing between this bug and a `secfoo
run` invocation that never completes. The shorter default timeout below is
intentional: we'd rather fail fast and let the user retry than tie up a
batch run.
"""

from __future__ import annotations

from pathlib import Path

from secfoo.agents.base import AgentAdapter
from secfoo.agents.models import (
    ModelInfo,
    parse_plain_model_lines,
    run_cli_models_command,
)


class CursorAdapter(AgentAdapter):
    name = "agent"
    binary = "agent"
    default_timeout_seconds = 900
    model_flag = "--model"
    curated_models = (
        ModelInfo(id="auto", display_name="Auto", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="claude-4.5-sonnet", display_name="Claude 4.5 Sonnet", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gpt-5", display_name="GPT-5", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gemini-2.5-pro", display_name="Gemini 2.5 Pro", source="curated", verified_at="2026-11-29"),
    )

    def list_models(self) -> list[ModelInfo]:
        for args in (["models"], ["--list-models"]):
            stdout = run_cli_models_command(self.binary, args)
            if stdout:
                parsed = parse_plain_model_lines(stdout, source="cli")
                if parsed:
                    return parsed
        return list(self.curated_models)

    def build_command(self, prompt: str, *, workdir: Path) -> list[str]:
        return [self.binary, *self.model_arguments(), "-p", prompt]
