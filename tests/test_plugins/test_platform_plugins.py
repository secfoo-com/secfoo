"""Tests for multi-platform agent plugins and MCP Registry manifest (#227)."""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 -- runs repo build_plugins.py script
import sys
from pathlib import Path

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover -- Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
PLUGINS = ROOT / "plugins"


def test_build_plugins_all_targets_in_sync():
    proc = subprocess.run(  # nosec B603
        [sys.executable, str(ROOT / "scripts" / "build_plugins.py"), "--target", "all", "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr


def test_platform_manifests_valid_and_local_first():
    # JSON manifests
    vscode = json.loads((PLUGINS / "vscode-secfoo" / "mcp.json").read_text(encoding="utf-8"))
    assert vscode["servers"]["secfoo"]["args"] == ["mcp", "serve"]

    gemini = json.loads((PLUGINS / "gemini-secfoo" / "gemini-extension.json").read_text(encoding="utf-8"))
    assert gemini["mcpServers"]["secfoo"]["args"] == ["mcp", "serve"]

    windsurf = json.loads((PLUGINS / "windsurf-secfoo" / "mcp_config.json").read_text(encoding="utf-8"))
    assert windsurf["mcpServers"]["secfoo"]["args"] == ["mcp", "serve"]

    jetbrains = json.loads((PLUGINS / "jetbrains-secfoo" / "mcp.json").read_text(encoding="utf-8"))
    assert jetbrains["mcpServers"]["secfoo"]["args"] == ["mcp", "serve"]

    # TOML manifests
    codex = tomllib.loads((PLUGINS / "codex-secfoo" / "config.toml").read_text(encoding="utf-8"))
    assert codex["mcp_servers"]["secfoo"]["args"] == ["mcp", "serve"]

    zed = tomllib.loads((PLUGINS / "zed-secfoo" / "extension.toml").read_text(encoding="utf-8"))
    assert zed["context_servers"]["secfoo"]["args"] == ["mcp", "serve"]

    # Registry manifest at repo root
    registry = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert "secfoo" in json.dumps(registry)

    # Zero hardcoded key tokens anywhere under plugins/
    for file_path in PLUGINS.rglob("*"):
        if file_path.is_file():
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            assert re.search(r"sfc_(?:ingest|view)_[A-Za-z0-9_-]{8,}", text) is None
