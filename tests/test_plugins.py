"""Tests for shared plugin builder (`scripts/build_plugins.py`) and `server.json` (#224)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import build_plugins


def test_server_json_follows_mcp_registry_schema():
    import re

    from secfoo.__about__ import __version__

    expected_release = re.sub(r"\.dev\d+$", "", __version__)
    data = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert "server.schema.json" in data["$schema"]
    assert data["name"] == "com.secfoo/secfoo"
    assert data["version"] == expected_release
    assert data["repository"]["url"] == "https://github.com/secfoo-com/secfoo"
    pkg = data["packages"][0]
    assert pkg["registryType"] == "pypi"
    assert pkg["identifier"] == "secfoo"
    assert pkg["version"] == expected_release
    assert pkg["transport"]["type"] == "stdio"
    assert [a["value"] for a in pkg["packageArguments"]] == ["mcp", "serve"]
    assert pkg["environmentVariables"][0]["name"] == "SECFOO_CLOUD_API_KEY"
    assert pkg["environmentVariables"][0]["isSecret"] is True


def test_build_plugins_renders_from_definitions_and_check_passes(tmp_path, monkeypatch):
    assert build_plugins.main(["--check"]) == 0

    claude_dir = tmp_path / "plugins" / "secfoo" / "skills"
    cursor_dir = tmp_path / "plugins" / "cursor-secfoo" / "skills"
    monkeypatch.setattr(build_plugins, "CLAUDE_SKILLS_DIR", claude_dir)
    monkeypatch.setattr(build_plugins, "CURSOR_SKILLS_DIR", cursor_dir)

    assert build_plugins.main(["--target", "claude"]) == 0
    sast_md = (claude_dir / "sast" / "SKILL.md").read_text(encoding="utf-8")
    assert "name: sast" in sast_md
    assert "submit_report" in sast_md
    assert "### [SEVERITY]" in sast_md
    assert build_plugins.main(["--target", "claude", "--check"]) == 0

    # Mutating a generated file causes `--check` to detect drift cleanly
    (claude_dir / "sast" / "SKILL.md").write_text("tampered\n", encoding="utf-8")
    assert build_plugins.main(["--target", "claude", "--check"]) == 1


def test_build_plugins_mcpb_archive_helper(tmp_path, monkeypatch):
    import zipfile

    import pytest

    monkeypatch.setattr(build_plugins, "CLAUDE_SKILLS_DIR", tmp_path / "c" / "skills")
    monkeypatch.setattr(build_plugins, "CURSOR_SKILLS_DIR", tmp_path / "u" / "skills")

    # Missing file detected by --check
    assert build_plugins.main(["--target", "cursor", "--check"]) == 1

    manifest_path = tmp_path / "packaging" / "mcpb" / "manifest.json"
    monkeypatch.setattr(build_plugins, "MCPB_MANIFEST_PATH", manifest_path)
    out_file = tmp_path / "dist" / "secfoo.mcpb"
    with pytest.raises(FileNotFoundError):
        build_plugins.build_mcpb_archive(out_file)

    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text('{"manifest_version":"0.4","name":"secfoo","version":"0.3.2"}\n', encoding="utf-8")
    assert build_plugins.main(["--target", "all", "--mcpb", "--mcpb-out", str(out_file)]) == 0
    with zipfile.ZipFile(out_file, "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names


def test_claude_marketplace_plugin_commands_and_mcpb_bundle(tmp_path):
    import re
    import zipfile

    from secfoo.__about__ import __version__

    expected_release = re.sub(r"\.dev\d+$", "", __version__)

    marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert marketplace["name"] == "secfoo"
    assert marketplace["metadata"]["version"] == expected_release
    assert any(
        p["name"] == "secfoo" and p["source"] == "./plugins/secfoo" and p["version"] == expected_release
        for p in marketplace["plugins"]
    )

    plugin_dir = ROOT / "plugins" / "secfoo"
    plugin_meta = json.loads((plugin_dir / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_meta["name"] == "secfoo"
    assert plugin_meta["version"] == expected_release
    assert plugin_meta["mcpServers"] == "./.mcp.json"

    mcp_raw = (plugin_dir / ".mcp.json").read_text(encoding="utf-8")
    assert "sfc_" not in mcp_raw
    assert "SECFOO_CLOUD_API_KEY" not in mcp_raw
    mcp_cfg = json.loads(mcp_raw)
    assert mcp_cfg["mcpServers"]["secfoo"] == {"command": "uvx", "args": ["secfoo", "mcp", "serve"]}

    for cmd in ("scan.md", "threat-model.md", "findings.md", "connect.md"):
        assert (plugin_dir / "commands" / cmd).is_file()

    mcpb_meta = json.loads((ROOT / "packaging" / "mcpb" / "manifest.json").read_text(encoding="utf-8"))
    assert mcpb_meta["manifest_version"] == "0.4"
    assert mcpb_meta["version"] == expected_release
    key_cfg = mcpb_meta["user_config"]["SECFOO_CLOUD_API_KEY"]
    assert key_cfg["sensitive"] is True
    assert key_cfg["required"] is False
    assert mcpb_meta["server"]["mcp_config"]["args"] == ["secfoo", "mcp", "serve"]

    real_out = tmp_path / "secfoo-real.mcpb"
    built = build_plugins.build_mcpb_archive(real_out)
    assert built.is_file()
    with zipfile.ZipFile(built, "r") as zf:
        assert "manifest.json" in zf.namelist()


def test_cursor_marketplace_plugin_and_readme_deeplink():
    import base64
    import re
    from urllib.parse import parse_qs, urlsplit

    from secfoo.__about__ import __version__

    expected_release = re.sub(r"\.dev\d+$", "", __version__)

    marketplace = json.loads((ROOT / ".cursor-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert marketplace["name"] == "secfoo-marketplace"
    assert any(p["name"] == "secfoo" and p["source"] == "plugins/cursor-secfoo" for p in marketplace["plugins"])

    plugin_dir = ROOT / "plugins" / "cursor-secfoo"
    plugin_meta = json.loads((plugin_dir / ".cursor-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_meta["name"] == "secfoo"
    assert plugin_meta["version"] == expected_release
    assert plugin_meta["mcpServers"] == "./.mcp.json"

    mcp_raw = (plugin_dir / ".mcp.json").read_text(encoding="utf-8")
    assert "sfc_" not in mcp_raw
    assert "SECFOO_CLOUD_API_KEY" not in mcp_raw
    mcp_cfg = json.loads(mcp_raw)
    assert mcp_cfg["mcpServers"]["secfoo"] == {"command": "uvx", "args": ["secfoo", "mcp", "serve"]}

    for cmd in ("scan.md", "threat-model.md", "findings.md", "connect.md"):
        assert (plugin_dir / "commands" / cmd).is_file()

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"cursor://anysphere\.cursor-deeplink/mcp/install\?[^\s)]+", readme)
    assert match is not None
    query = parse_qs(urlsplit(match.group(0)).query)
    assert query["name"] == ["secfoo"]
    decoded = json.loads(base64.b64decode(query["config"][0]).decode("utf-8"))
    assert decoded == {"command": "uvx", "args": ["secfoo", "mcp", "serve"]}


def test_other_agent_platform_manifests_and_shared_skills():
    import re

    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    from secfoo.__about__ import __version__

    expected_release = re.sub(r"\.dev\d+$", "", __version__)

    # Gemini CLI extension (manifest + commands/ + skills/ at root; context file under packaging/gemini/)
    gem = json.loads((ROOT / "gemini-extension.json").read_text(encoding="utf-8"))
    assert gem["version"] == expected_release
    assert gem["contextFileName"] == "packaging/gemini/GEMINI.md"
    assert (ROOT / gem["contextFileName"]).is_file()
    assert gem["mcpServers"]["secfoo"]["args"] == ["secfoo", "mcp", "serve"]
    assert "trust" not in gem["mcpServers"]["secfoo"]
    assert (ROOT / "skills" / "sast" / "SKILL.md").is_file()
    toml_cmd = tomllib.loads((ROOT / "commands" / "secfoo" / "sast.toml").read_text(encoding="utf-8"))
    assert "prompt" in toml_cmd and "description" in toml_cmd
    assert "packaging/gemini/GEMINI.md" in toml_cmd["prompt"]

    # Copilot + VS Code / Open VSX
    cop = json.loads((ROOT / "plugins" / "copilot-secfoo" / "plugin.json").read_text(encoding="utf-8"))
    assert cop["version"] == expected_release
    vsc = json.loads((ROOT / "packaging" / "vscode" / "package.json").read_text(encoding="utf-8"))
    assert vsc["version"] == expected_release
    assert "SARIF" not in vsc["description"]
    assert vsc["contributes"]["mcpServerDefinitionProviders"][0]["id"] == "secfoo.mcp"
    assert (ROOT / "plugins" / "copilot-secfoo" / "skills" / "sast" / "SKILL.md").is_file()

    # Keep repo root free of .agents/skills/ and unverified Zed TOML
    assert not (ROOT / ".agents" / "skills").exists()
    assert not (ROOT / "packaging" / "zed" / "extension.toml").exists()

    # Generic client templates
    clients = json.loads((ROOT / "packaging" / "mcp-clients" / "clients.json").read_text(encoding="utf-8"))
    raw_all = json.dumps([gem, cop, vsc, clients])
    assert "sfc_ingest_" not in raw_all and "sfc_view_" not in raw_all

    # docs/agents.md documents the Where to get secfoo matrix
    agents_doc = (ROOT / "docs" / "agents.md").read_text(encoding="utf-8")
    assert "## Where to get secfoo" in agents_doc
    for platform in ("Official MCP Registry", "VS Code", "Gemini CLI", "OpenAI Codex", "Windsurf"):
        assert platform in agents_doc
