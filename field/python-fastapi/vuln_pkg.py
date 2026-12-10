"""Simulated vulnerable dependency functions for Python field testing."""


def render_template_unsafe(name: str) -> str:
    return f"hello:{name}"


def unused_legacy_parser(payload: str) -> str:
    return payload.strip()
