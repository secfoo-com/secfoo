"""ModelInfo, in a module of its own: both agents.base and agents.models use
it, and agents.models imports agents.base, so it can't live in either."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelInfo:
    """One model choice exposed by an agent adapter."""

    id: str
    display_name: str = ""
    source: str = "curated"  # "cli" | "provider" | "litellm" | "curated"
    verified_at: str | None = None

    @property
    def is_live(self) -> bool:
        return self.source != "curated"
