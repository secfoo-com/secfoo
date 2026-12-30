"""OpenCode CLI adapter, tested against opencode 1.18.34.

The non-interactive `run` command reads the prompt from stdin and rejects
permission requests without --auto. Read-only permissions are configured via
OPENCODE_CONFIG_CONTENT and OPENCODE_PERMISSION; --pure disables external plugins.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import ClassVar

from secfoo.agents.base import AgentAdapter, Usage
from secfoo.agents.models import (
    ModelInfo,
    parse_plain_model_lines,
    run_cli_models_command,
)


def _events(stdout: str):
    # Not splitlines(): JSON may hold a raw U+2028 or U+0085, which is no line end.
    for line in stdout.split("\n"):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and isinstance(event.get("part"), dict):
            yield event


class OpenCodeAdapter(AgentAdapter):
    name = "opencode"
    binary = "opencode"
    prompt_via_stdin = True
    model_flag = "-m"
    curated_models = (
        ModelInfo(id="anthropic/claude-sonnet-4-5", display_name="Claude Sonnet 4.5", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="openai/gpt-5", display_name="GPT-5", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="google/gemini-2.5-pro", display_name="Gemini 2.5 Pro", source="curated", verified_at="2026-11-29"),
    )

    def list_models(self) -> list[ModelInfo]:
        stdout = run_cli_models_command(self.binary, ["models"])
        if stdout:
            parsed = parse_plain_model_lines(stdout, source="cli")
            if parsed:
                return parsed
        return list(self.curated_models)
    extra_env: ClassVar[dict[str, str]] = {
        "OPENCODE_CONFIG_CONTENT": json.dumps(
            {"permission": {"bash": "deny", "edit": "deny", "webfetch": "deny"}}
        ),
        "OPENCODE_PERMISSION": json.dumps({"bash": "deny", "edit": "deny", "webfetch": "deny"}),
    }

    def build_command(self, prompt: str, *, workdir: Path) -> list[str]:
        return [
            self.binary, "run", "--pure", "--format", "json",
            "--dir", str(workdir), *self.model_arguments(),
        ]

    def extract_report(self, stdout: str) -> str:
        parts = [
            event["part"]["text"]
            for event in _events(stdout)
            if event.get("type") == "text" and isinstance(event["part"].get("text"), str)
        ]
        return "\n".join(parts) if parts else stdout

    def extract_usage(self, stdout: str) -> Usage:
        steps = [event["part"] for event in _events(stdout) if event.get("type") == "step_finish"]
        if not steps:
            return Usage()

        def total(values):
            numbers = [value for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)]
            return sum(numbers) if numbers else None

        tokens = [part.get("tokens") if isinstance(part.get("tokens"), dict) else {} for part in steps]
        # OpenCode's "input" excludes cached tokens and its "output" excludes
        # reasoning; secfoo's columns are the full prompt and output.
        caches = [token.get("cache") if isinstance(token.get("cache"), dict) else {} for token in tokens]
        return Usage(
            input_tokens=total(
                [token.get("input") for token in tokens]
                + [cache.get(key) for cache in caches for key in ("read", "write")]
            ),
            output_tokens=total(token.get(key) for token in tokens for key in ("output", "reasoning")),
            cost_usd=total(part.get("cost") for part in steps),
        )
