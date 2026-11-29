"""Gemini CLI adapter.

Flags verified against a real `gemini --help` (Aug 2026): `-p`/`--prompt`
for headless mode, `-o`/`--output-format json` for structured output.

Note: on individual/free-tier accounts, Google has been migrating users to
Antigravity CLI -- a real invocation on such an account fails fast with
`IneligibleTierError` rather than hanging, which surfaces correctly here as
`status="failed"` with the error in `stderr`. If this adapter consistently
fails with that error, prefer the `antigravity` agent instead.
"""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.agents.base import AgentAdapter, Usage
from secfoo.agents.models import ModelInfo, fetch_gemini_models


class GeminiAdapter(AgentAdapter):
    name = "gemini"
    binary = "gemini"
    default_timeout_seconds = 1800
    model_flag = "--model"
    curated_models = (
        ModelInfo(id="gemini-2.5-pro", display_name="Gemini 2.5 Pro", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gemini-2.5-flash", display_name="Gemini 2.5 Flash", source="curated", verified_at="2026-11-29"),
        ModelInfo(id="gemini-2.5-flash-lite", display_name="Gemini 2.5 Flash-Lite", source="curated", verified_at="2026-11-29"),
    )

    def list_models(self) -> list[ModelInfo]:
        live = fetch_gemini_models()
        if live:
            return live
        return list(self.curated_models)

    def build_command(self, prompt: str, *, workdir: Path) -> list[str]:
        # Deliberately no --yolo: a read-only review never needs
        # auto-approved write access, and we'd rather a blocked tool call
        # show up as a lower-quality report than silently grant it edit
        # rights.
        # --skip-trust: secfoo always runs headless against arbitrary
        # targets (cloned repos, user paths) — without this, Gemini CLI
        # exits immediately in non-interactive mode on an untrusted cwd.
        return [self.binary, *self.model_arguments(), "-p", prompt, "--output-format", "json", "--skip-trust"]

    def extract_report(self, stdout: str) -> str:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            return stdout
        return payload.get("response", payload.get("result", stdout))

    def extract_usage(self, stdout: str) -> Usage:
        # `--output-format json` carries per-model token counts under
        # stats.models.<model>.tokens, but no cost.
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            return Usage()
        models = (payload.get("stats") or {}).get("models") if isinstance(payload, dict) else None
        if not isinstance(models, dict) or not models:
            return Usage()
        tokens = [m.get("tokens") or {} for m in models.values() if isinstance(m, dict)]
        return Usage(
            input_tokens=sum(t.get("prompt") or 0 for t in tokens),
            output_tokens=sum(t.get("candidates") or 0 for t in tokens),
        )
