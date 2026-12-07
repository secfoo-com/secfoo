"""Secfoo pre-built automations engine and CLI management (#240, #242)."""

from __future__ import annotations

from secfoo.automations.engine import HookOutcome, resume_hook, run_hook
from secfoo.automations.recipes import AutomationRecipe, load_all_recipes, load_recipe

__all__ = [
    "AutomationRecipe",
    "HookOutcome",
    "load_all_recipes",
    "load_recipe",
    "resume_hook",
    "run_hook",
]
