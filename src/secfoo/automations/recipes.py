"""Loads automation recipe definitions (`*.toml`) safely (#242).

Loaded strictly from built-in recipes under `src/secfoo/automations/recipes/`
and user recipes under `$SECFOO_HOME/automations/`. Recipes are NEVER loaded
from a target repository (same security boundary as `skills/loader.py`).
"""

from __future__ import annotations

import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from secfoo.config import STORE_DIR

logger = logging.getLogger(__name__)

BUILTIN_RECIPES_DIR = Path(__file__).parent / "recipes"
_RECIPE_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
VALID_SCOPES = frozenset({"staged", "turn_changes", "repo"})
VALID_MODES = frozenset({"delegate", "host"})
VALID_FAIL_ON = frozenset({"critical", "high", "medium", "low"})


class RecipeLoadError(ValueError):
    """Raised when an automation recipe definition is invalid or missing."""


@dataclass(frozen=True)
class AutomationRecipe:
    id: str
    version: int
    description: str
    skills: tuple[str, ...]
    events: tuple[str, ...]
    scope: str = "repo"
    shell_match: str | None = None
    blocking: bool = False
    fail_on: str = "high"
    budget_seconds: int = 120
    max_cost: float = 0.50
    default_mode: str = "delegate"
    path_globs: tuple[str, ...] = ()
    source: str = "builtin"

    @property
    def is_builtin(self) -> bool:
        return self.source == "builtin"


def _parse_recipe_file(path: Path, *, source: str) -> AutomationRecipe:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rid = str(data.get("id") or "").strip()
    if not _RECIPE_ID_RE.fullmatch(rid):
        raise RecipeLoadError(f"{path}: invalid recipe id {rid!r}")
    version = data.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise RecipeLoadError(f"{path}: version must be a positive integer")
    desc = str(data.get("description") or "").strip()
    if not desc:
        raise RecipeLoadError(f"{path}: description is required")

    skills_raw = data.get("skills")
    if not isinstance(skills_raw, list) or not all(isinstance(s, str) and s.strip() for s in skills_raw):
        raise RecipeLoadError(f"{path}: skills must be a list of strings")
    events_raw = data.get("events")
    if not isinstance(events_raw, list) or not events_raw or not all(isinstance(e, str) and e.strip() for e in events_raw):
        raise RecipeLoadError(f"{path}: events must be a non-empty list of strings")

    scope_raw = str(data.get("scope") or "repo").strip()
    path_globs: tuple[str, ...] = ()
    if scope_raw.startswith("paths:"):
        globs_str = scope_raw[len("paths:") :].strip()
        path_globs = tuple(g.strip() for g in globs_str.split(",") if g.strip())
        if not path_globs:
            raise RecipeLoadError(f"{path}: paths: scope requires at least one glob")
    elif scope_raw not in VALID_SCOPES:
        raise RecipeLoadError(f"{path}: unsupported scope {scope_raw!r}")

    shell_match = data.get("shell_match")
    if shell_match is not None:
        if not isinstance(shell_match, str) or not shell_match.strip():
            raise RecipeLoadError(f"{path}: shell_match must be a non-empty regex string")
        try:
            re.compile(shell_match)
        except re.error as exc:
            raise RecipeLoadError(f"{path}: invalid shell_match regex: {exc}") from exc

    fail_on = str(data.get("fail_on") or "high").strip().lower()
    if fail_on not in VALID_FAIL_ON:
        raise RecipeLoadError(f"{path}: invalid fail_on {fail_on!r}")

    mode = str(data.get("default_mode") or "delegate").strip().lower()
    if mode not in VALID_MODES:
        raise RecipeLoadError(f"{path}: invalid default_mode {mode!r}")

    budget = int(data.get("budget_seconds", 120))
    max_cost = float(data.get("max_cost", 0.50))
    return AutomationRecipe(
        id=rid,
        version=version,
        description=desc,
        skills=tuple(s.strip() for s in skills_raw),
        events=tuple(e.strip() for e in events_raw),
        scope=scope_raw,
        shell_match=shell_match,
        blocking=bool(data.get("blocking", False)),
        fail_on=fail_on,
        budget_seconds=max(1, budget),
        max_cost=max(0.0, max_cost),
        default_mode=mode,
        path_globs=path_globs,
        source=source,
    )


def load_all_recipes(*, user_dir: Path | None = None) -> dict[str, AutomationRecipe]:
    """Return mapping `{recipe_id: AutomationRecipe}` from built-in and user folders."""
    recipes: dict[str, AutomationRecipe] = {}
    for path in sorted(BUILTIN_RECIPES_DIR.glob("*.toml")):
        rec = _parse_recipe_file(path, source="builtin")
        recipes[rec.id] = rec

    u_dir = user_dir or (STORE_DIR / "automations")
    if u_dir.is_dir():
        for path in sorted(u_dir.glob("*.toml")):
            try:
                rec = _parse_recipe_file(path, source="user")
                if rec.id not in recipes:
                    recipes[rec.id] = rec
            except (OSError, tomllib.TOMLDecodeError, RecipeLoadError) as exc:
                logger.warning("Skipping invalid user automation recipe %s: %s", path, exc)
    return recipes


def load_recipe(recipe_id: str, *, user_dir: Path | None = None) -> AutomationRecipe:
    clean = (recipe_id or "").strip()
    recipes = load_all_recipes(user_dir=user_dir)
    if clean not in recipes:
        raise RecipeLoadError(f"Unknown automation recipe: {clean!r}")
    return recipes[clean]
