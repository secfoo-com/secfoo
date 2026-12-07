"""Recipe loader for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover -- Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

BUILTIN_RECIPES_DIR = Path(__file__).resolve().parent / "recipes"
DEFAULT_USER_RECIPES_DIR = Path.home() / ".secfoo" / "automations"


@dataclass(frozen=True)
class Recipe:
    """Versioned automation recipe loaded from built-in or user TOML."""

    id: str
    version: int
    description: str
    skills: tuple[str, ...]
    events: tuple[str, ...]
    shell_match: str | None = None
    scope: str = "turn_changes"
    blocking: bool = True
    fail_on: str = "high"
    budget_seconds: int = 120
    max_cost: float = 0.50
    default_mode: str = "delegate"
    agent: str | None = None
    source_path: Path | None = None

    def matches_shell(self, command: str) -> bool:
        if not self.shell_match:
            return True
        if not command:
            return False
        return re.search(self.shell_match, command) is not None


def _parse_recipe(path: Path) -> Recipe:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rid = str(data["id"])
    return Recipe(
        id=rid,
        version=int(data.get("version", 1)),
        description=str(data.get("description", "")),
        skills=tuple(str(s) for s in data.get("skills", [])),
        events=tuple(str(e) for e in data.get("events", [])),
        shell_match=str(data["shell_match"]) if data.get("shell_match") else None,
        scope=str(data.get("scope", "turn_changes")),
        blocking=bool(data.get("blocking", True)),
        fail_on=str(data.get("fail_on", "high")),
        budget_seconds=int(data.get("budget_seconds", 120)),
        max_cost=float(data.get("max_cost", 0.50)),
        default_mode=str(data.get("default_mode", "delegate")),
        agent=str(data["agent"]) if data.get("agent") else None,
        source_path=path,
    )


def load_recipes(*, user_dir: Path | None = DEFAULT_USER_RECIPES_DIR) -> dict[str, Recipe]:
    """Load built-in recipes, plus user-configured recipes (never from target repos)."""
    recipes: dict[str, Recipe] = {}
    for directory in (BUILTIN_RECIPES_DIR, user_dir):
        if directory is None or not directory.is_dir():
            continue
        for toml_file in sorted(directory.glob("*.toml")):
            recipe = _parse_recipe(toml_file)
            recipes[recipe.id] = recipe
    return recipes


def get_recipe(recipe_id: str, *, user_dir: Path | None = DEFAULT_USER_RECIPES_DIR) -> Recipe | None:
    return load_recipes(user_dir=user_dir).get(recipe_id)
