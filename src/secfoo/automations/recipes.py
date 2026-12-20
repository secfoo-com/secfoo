"""Recipe loader for `secfoo hook` and `secfoo automations` (#242)."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover -- Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

BUILTIN_RECIPES_DIR = Path(__file__).resolve().parent / "recipes"
DEFAULT_USER_RECIPES_DIR = Path.home() / ".secfoo" / "automations"


_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_GIT_VALUE_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path", "--config-env"}
)
_SHELL_SEPS = frozenset({"&&", "||", ";", "|", "&", "\n"})


def _split_shell_segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in lexer:
        if tok in _SHELL_SEPS or (tok and set(tok) <= {";", "&", "|", "\n"}):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _normalize_git_tokens(tokens: list[str]) -> tuple[list[str], str | None]:
    """Strip git global options before the subcommand; return (normalized_tokens, -C dir)."""
    if not tokens or tokens[0] != "git":
        return tokens, None
    out = ["git"]
    git_c_dir: str | None = None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            out.extend(tokens[i + 1 :])
            break
        if tok in _GIT_VALUE_OPTS:
            if i + 1 < len(tokens):
                if tok == "-C":
                    git_c_dir = tokens[i + 1]
                i += 2
                continue
            break
        if tok.startswith("-C") and len(tok) > 2:
            git_c_dir = tok[2:]
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        out.extend(tokens[i:])
        break
    return out, git_c_dir


def _iter_normalized_segments(command: str, base_cwd: str = ".") -> list[tuple[str, str]]:
    """Yield (normalized_command_str, effective_cwd) for each shell segment."""
    try:
        segments = _split_shell_segments(command)
    except ValueError:
        return [(command, base_cwd)]

    results: list[tuple[str, str]] = []
    current_cwd = Path(base_cwd)
    for seg in segments:
        idx = 0
        while idx < len(seg) and _ENV_ASSIGN_RE.match(seg[idx]):
            idx += 1
        trimmed = seg[idx:]
        if not trimmed:
            continue
        if trimmed[0] == "cd" and len(trimmed) >= 2 and not trimmed[1].startswith("-"):
            target = Path(trimmed[1])
            current_cwd = target if target.is_absolute() else current_cwd / target
        norm_tokens, git_c_dir = _normalize_git_tokens(trimmed)
        seg_cwd = current_cwd
        if git_c_dir:
            c_path = Path(git_c_dir)
            seg_cwd = c_path if c_path.is_absolute() else current_cwd / c_path
        results.append((" ".join(norm_tokens), str(seg_cwd)))
    return results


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
        for seg_cmd, _ in _iter_normalized_segments(command):
            if re.search(self.shell_match, seg_cmd) is not None:
                return True
        return False

    def resolve_shell_cwd(self, command: str, base_cwd: str = ".") -> str:
        """Return the effective working directory for the first matching shell segment."""
        if not command:
            return base_cwd
        for seg_cmd, seg_cwd in _iter_normalized_segments(command, base_cwd=base_cwd):
            if not self.shell_match or re.search(self.shell_match, seg_cmd) is not None:
                return seg_cwd
        return base_cwd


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
