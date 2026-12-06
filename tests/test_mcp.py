from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import tomlkit

from secfoo import mcp
from secfoo.settings import MCPServerConfig


@pytest.fixture(autouse=True)
def _agent_clis_on_path(monkeypatch):
    # Existing sync tests assume the gemini/agent CLIs are installed.
    monkeypatch.setattr(mcp.shutil, "which", lambda name: f"/usr/bin/{name}")


STDIO_SERVER = MCPServerConfig(
    name="Atlassian-Rovo-MCP",
    command="npx",
    args=["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"],
)
REMOTE_SERVER = MCPServerConfig(
    name="example",
    url="https://example.com/mcp",
    transport="http",
    headers={"Authorization": "Bearer abc"},
)


# ---------- claude: ephemeral config ----------


def test_write_claude_mcp_config_returns_none_when_no_servers(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp, "STORE_DIR", tmp_path)
    monkeypatch.setattr(mcp, "CLAUDE_MCP_CONFIG_PATH", tmp_path / "claude-mcp-config.json")
    assert mcp.write_claude_mcp_config([]) is None


def test_write_claude_mcp_config_stdio_shape(tmp_path, monkeypatch):
    config_path = tmp_path / "claude-mcp-config.json"
    monkeypatch.setattr(mcp, "STORE_DIR", tmp_path)
    monkeypatch.setattr(mcp, "CLAUDE_MCP_CONFIG_PATH", config_path)

    result_path = mcp.write_claude_mcp_config([STDIO_SERVER])
    assert result_path == config_path
    payload = json.loads(config_path.read_text())
    assert payload == {
        "mcpServers": {
            "Atlassian-Rovo-MCP": {
                "command": "npx",
                "args": ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"],
            }
        }
    }


def test_write_claude_mcp_config_remote_shape(tmp_path, monkeypatch):
    config_path = tmp_path / "claude-mcp-config.json"
    monkeypatch.setattr(mcp, "STORE_DIR", tmp_path)
    monkeypatch.setattr(mcp, "CLAUDE_MCP_CONFIG_PATH", config_path)

    mcp.write_claude_mcp_config([REMOTE_SERVER])
    payload = json.loads(config_path.read_text())
    assert payload["mcpServers"]["example"] == {
        "type": "http",
        "url": "https://example.com/mcp",
        "headers": {"Authorization": "Bearer abc"},
    }


# ---------- gemini: persistent via `gemini mcp add` ----------


def test_gemini_existing_names_parses_real_output_format(monkeypatch):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd, 0, stdout="Configured MCP servers:\n\n✗ my-server: echo  (stdio) - Disconnected\n", stderr=""
        )

    monkeypatch.setattr(mcp.subprocess, "run", fake_run)
    assert mcp._gemini_existing_names() == {"my-server"}


def test_sync_gemini_skips_already_configured(monkeypatch):
    monkeypatch.setattr(mcp, "_gemini_existing_names", lambda: {"Atlassian-Rovo-MCP"})

    def fail_if_called(cmd, **kwargs):
        raise AssertionError("should not attempt to add an already-configured server")

    monkeypatch.setattr(mcp.subprocess, "run", fail_if_called)
    results = mcp.sync_gemini([STDIO_SERVER])
    assert results == [mcp.SyncResult("Atlassian-Rovo-MCP", True, "already configured, skipped")]


def test_sync_gemini_adds_new_server(monkeypatch):
    monkeypatch.setattr(mcp, "_gemini_existing_names", lambda: set())
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(mcp.subprocess, "run", fake_run)
    results = mcp.sync_gemini([STDIO_SERVER])
    assert results[0].ok is True
    assert results[0].message == "added"
    assert captured["cmd"][:4] == ["/usr/bin/gemini", "mcp", "add", "--scope"]
    assert "Atlassian-Rovo-MCP" in captured["cmd"]


def test_sync_gemini_reports_failure(monkeypatch):
    monkeypatch.setattr(mcp, "_gemini_existing_names", lambda: set())

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")

    monkeypatch.setattr(mcp.subprocess, "run", fake_run)
    results = mcp.sync_gemini([STDIO_SERVER])
    assert results[0].ok is False
    assert "boom" in results[0].message


# ---------- agent (Cursor): persistent via ~/.cursor/mcp.json ----------


def test_sync_cursor_creates_new_config_file(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))

    results = mcp.sync_cursor([STDIO_SERVER])
    assert results[0].ok is True
    payload = json.loads(cursor_path.read_text())
    assert payload["mcpServers"]["Atlassian-Rovo-MCP"]["command"] == "npx"


def test_sync_cursor_preserves_existing_unrelated_entries(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text(json.dumps({"mcpServers": {"other-server": {"command": "foo"}}}))
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))

    mcp.sync_cursor([STDIO_SERVER])
    payload = json.loads(cursor_path.read_text())
    assert "other-server" in payload["mcpServers"]
    assert "Atlassian-Rovo-MCP" in payload["mcpServers"]


def test_sync_cursor_skips_already_configured(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text(json.dumps({"mcpServers": {"Atlassian-Rovo-MCP": {"command": "npx"}}}))
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)

    def fail_if_called(cmd, **kwargs):
        raise AssertionError("should not call `agent mcp enable` for an already-configured server")

    monkeypatch.setattr(mcp.subprocess, "run", fail_if_called)
    results = mcp.sync_cursor([STDIO_SERVER])
    assert results == [mcp.SyncResult("Atlassian-Rovo-MCP", True, "already configured, skipped")]


def test_sync_cursor_reports_enable_failure(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "denied"))

    results = mcp.sync_cursor([STDIO_SERVER])
    assert results[0].ok is False
    assert "denied" in results[0].message


def test_sync_cursor_rejects_non_object_config(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text("[]")
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)

    results = mcp.sync_cursor([STDIO_SERVER])
    assert results[0].ok is False
    assert str(cursor_path) in results[0].message


def test_sync_cursor_rejects_non_object_mcp_servers(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text(json.dumps({"mcpServers": []}))
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)

    results = mcp.sync_cursor([STDIO_SERVER])
    assert results[0].ok is False
    assert str(cursor_path) in results[0].message


def test_sync_cursor_keeps_other_top_level_keys(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text(json.dumps({"mcpServers": {}, "customKey": {"a": 1}}))
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))

    results = mcp.sync_cursor([STDIO_SERVER])
    assert results[0].ok is True
    payload = json.loads(cursor_path.read_text())
    assert payload["customKey"] == {"a": 1}
    assert "Atlassian-Rovo-MCP" in payload["mcpServers"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
@pytest.mark.parametrize("existing_mode", [None, 0o644], ids=["new-file", "existing-0644"])
def test_sync_cursor_writes_config_owner_only(tmp_path, monkeypatch, existing_mode):
    # The file holds each server's env and headers (bearer keys, API tokens).
    cursor_path = tmp_path / "mcp.json"
    if existing_mode is not None:
        cursor_path.write_text(json.dumps({"mcpServers": {}}))
        cursor_path.chmod(existing_mode)
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))

    results = mcp.sync_cursor([REMOTE_SERVER])
    assert results[0].ok is True
    assert stat.S_IMODE(cursor_path.stat().st_mode) == 0o600
    assert json.loads(cursor_path.read_text())["mcpServers"]["example"]["headers"] == {"Authorization": "Bearer abc"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_sync_cursor_tightens_an_existing_file_even_when_nothing_is_added(tmp_path, monkeypatch):
    # A file an older secfoo wrote at 0644 must not stay world-readable just
    # because every server is already configured on the re-run.
    cursor_path = tmp_path / "mcp.json"
    cursor_path.write_text(json.dumps({"mcpServers": {"example": {"headers": {"Authorization": "Bearer abc"}}}}))
    cursor_path.chmod(0o644)
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)

    results = mcp.sync_cursor([REMOTE_SERVER])
    assert results == [mcp.SyncResult("example", True, "already configured, skipped")]
    assert stat.S_IMODE(cursor_path.stat().st_mode) == 0o600


# ---------- codex: persistent via ~/.codex/config.toml ----------


def test_sync_codex_creates_new_config_file(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is True
    assert f"added to {codex_path}" in results[0].message
    doc = tomlkit.parse(codex_path.read_text(encoding="utf-8"))
    assert doc["mcp_servers"]["Atlassian-Rovo-MCP"]["command"] == "npx"
    assert doc["mcp_servers"]["Atlassian-Rovo-MCP"]["args"] == [
        "-y",
        "mcp-remote@latest",
        "https://mcp.atlassian.com/v1/mcp/authv2",
    ]


def test_sync_codex_stdio_with_env(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    server = MCPServerConfig(name="env-server", command="run", env={"MY_KEY": "val"})
    results = mcp.sync_codex([server])
    assert results[0].ok is True
    doc = tomlkit.parse(codex_path.read_text(encoding="utf-8"))
    assert doc["mcp_servers"]["env-server"]["env"]["MY_KEY"] == "val"


def test_sync_codex_remote_streamable_http(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([REMOTE_SERVER])
    assert results[0].ok is True
    doc = tomlkit.parse(codex_path.read_text(encoding="utf-8"))
    assert doc["mcp_servers"]["example"]["url"] == "https://example.com/mcp"
    headers = doc["mcp_servers"]["example"]["http_headers"]
    assert headers["Authorization"] == "Bearer abc"


def test_sync_codex_rejects_sse(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    sse_server = MCPServerConfig(
        name="sse-srv", url="https://example.com/sse", transport="sse"
    )
    results = mcp.sync_codex([sse_server])
    assert results[0].ok is False
    assert "SSE transport" in results[0].message


def test_sync_codex_preserves_existing_config_and_comments(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    initial_content = (
        '# Global configuration\nmodel = "gpt-5.6-terra"\n\n[features]\nmulti_agent = true  # needed\n'
    )
    codex_path.write_text(initial_content, encoding="utf-8")
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is True
    content = codex_path.read_text(encoding="utf-8")
    assert "# Global configuration" in content
    assert 'model = "gpt-5.6-terra"' in content
    assert "multi_agent = true  # needed" in content
    doc = tomlkit.parse(content)
    assert "Atlassian-Rovo-MCP" in doc["mcp_servers"]


def test_sync_codex_skips_already_configured(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    codex_path.write_text(
        '[mcp_servers.example]\nurl = "https://example.com/mcp"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([REMOTE_SERVER])
    assert results == [mcp.SyncResult("example", True, "already configured, skipped")]


def test_sync_codex_reports_missing_cli(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)
    monkeypatch.setattr(mcp.shutil, "which", lambda name: None)

    results = mcp.sync_codex([STDIO_SERVER])
    assert len(results) == 1
    assert results[0].ok is False
    assert "codex" in results[0].message
    assert not codex_path.exists()


def test_sync_codex_rejects_invalid_toml(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    codex_path.write_text("invalid [ [ toml", encoding="utf-8")
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is False
    assert str(codex_path) in results[0].message


def test_sync_codex_rejects_non_table_mcp_servers(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    codex_path.write_text('mcp_servers = "not a table"\n', encoding="utf-8")
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is False
    assert str(codex_path) in results[0].message


def test_sync_codex_rejects_non_table_root_doc(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    codex_path.write_text("a = 1", encoding="utf-8")
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)
    monkeypatch.setattr(mcp.tomlkit, "parse", lambda text: "not a table")

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is False
    assert "not a TOML table" in results[0].message


def test_sync_codex_rejects_server_without_command_or_url(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    mock_server = type("MockServer", (), {"name": "empty", "command": None, "url": None})()
    results = mcp.sync_codex([mock_server])
    assert results[0].ok is False
    assert "must define either 'command' or 'url'" in results[0].message


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_sync_codex_writes_config_owner_only(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([REMOTE_SERVER])
    assert results[0].ok is True
    assert stat.S_IMODE(codex_path.stat().st_mode) == 0o600


def test_codex_config_path_honours_codex_home(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", None)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    assert mcp.codex_config_path() == tmp_path / "codex-home" / "config.toml"

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is True
    assert (tmp_path / "codex-home" / "config.toml").exists()


def test_codex_config_path_defaults_to_home_dot_codex(monkeypatch):
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", None)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    assert mcp.codex_config_path() == Path.home() / ".codex" / "config.toml"


def test_sync_codex_new_file_has_no_empty_mcp_servers_header(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    mcp.sync_codex([REMOTE_SERVER])
    text = codex_path.read_text(encoding="utf-8")
    assert "[mcp_servers]\n" not in text
    assert "[mcp_servers.example]" in text


def test_sync_codex_reports_inline_mcp_servers_table(tmp_path, monkeypatch):
    codex_path = tmp_path / "config.toml"
    original = 'mcp_servers = { other = { command = "x" } }\n'
    codex_path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(mcp, "CODEX_CONFIG_PATH", codex_path)

    results = mcp.sync_codex([STDIO_SERVER])
    assert results[0].ok is False
    assert "inline table" in results[0].message
    assert codex_path.read_text(encoding="utf-8") == original


# ---------- opencode: persistent via opencode.json merge ----------


def test_sync_opencode_creates_new_config_file(tmp_path, monkeypatch):
    oc_path = tmp_path / "opencode" / "opencode.json"
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", oc_path)

    results = mcp.sync_opencode([STDIO_SERVER])
    assert results == [mcp.SyncResult("Atlassian-Rovo-MCP", True, f"added to {oc_path}")]
    payload = json.loads(oc_path.read_text(encoding="utf-8"))
    assert payload == {
        "mcp": {
            "servers": {
                "Atlassian-Rovo-MCP": {
                    "type": "local",
                    "command": ["npx", "-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"],
                }
            }
        }
    }


def test_sync_opencode_stdio_with_env_and_remote_with_headers(tmp_path, monkeypatch):
    oc_path = tmp_path / "opencode.json"
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", oc_path)
    stdio_with_env = MCPServerConfig(name="mem", command="uvx", args=["secfoo-memory"], env={"TOKEN": "s3cr3t"})

    results = mcp.sync_opencode([stdio_with_env, REMOTE_SERVER])
    assert all(r.ok for r in results)
    servers = json.loads(oc_path.read_text(encoding="utf-8"))["mcp"]["servers"]
    assert servers["mem"] == {
        "type": "local",
        "command": ["uvx", "secfoo-memory"],
        "environment": {"TOKEN": "s3cr3t"},
    }
    assert servers["example"] == {
        "type": "remote",
        "url": "https://example.com/mcp",
        "headers": {"Authorization": "Bearer abc"},
    }


def test_sync_opencode_preserves_existing_keys_and_skips_configured(tmp_path, monkeypatch):
    oc_path = tmp_path / "opencode.json"
    oc_path.write_text(
        json.dumps(
            {
                "model": "openai/gpt-5",
                "mcp": {"servers": {"existing": {"type": "local", "command": ["echo"]}}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", oc_path)

    results = mcp.sync_opencode(
        [MCPServerConfig(name="existing", command="npx"), REMOTE_SERVER]
    )
    assert results[0] == mcp.SyncResult("existing", True, "already configured, skipped")
    assert results[1].ok is True
    parsed = json.loads(oc_path.read_text(encoding="utf-8"))
    assert parsed["model"] == "openai/gpt-5"
    assert "existing" in parsed["mcp"]["servers"]
    assert "example" in parsed["mcp"]["servers"]


def test_sync_opencode_reports_missing_cli_and_invalid_json(tmp_path, monkeypatch):
    oc_path = tmp_path / "opencode.json"
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", oc_path)
    monkeypatch.setattr(mcp.shutil, "which", lambda name: None)
    results = mcp.sync_opencode([STDIO_SERVER])
    assert results[0].ok is False
    assert "opencode" in results[0].message

    monkeypatch.setattr(mcp.shutil, "which", lambda name: "/usr/bin/opencode")
    oc_path.write_text("{bad json", encoding="utf-8")
    results = mcp.sync_opencode([STDIO_SERVER])
    assert results[0].ok is False
    assert "not valid JSON" in results[0].message


def test_sync_opencode_rejects_invalid_shapes_and_owner_only_permissions(tmp_path, monkeypatch):
    oc_path = tmp_path / "opencode.json"
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", oc_path)
    oc_path.write_text(json.dumps({"mcp": "not-an-object"}), encoding="utf-8")
    assert mcp.sync_opencode([STDIO_SERVER])[0].ok is False

    oc_path.unlink()
    mcp.sync_opencode([REMOTE_SERVER])
    if mcp.os.name == "posix":
        assert stat.S_IMODE(oc_path.stat().st_mode) == 0o600


def test_opencode_config_path_respects_env_overrides(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp, "OPENCODE_CONFIG_PATH", None)
    explicit = tmp_path / "custom.json"
    monkeypatch.setenv("OPENCODE_CONFIG", str(explicit))
    assert mcp.opencode_config_path() == explicit

    monkeypatch.delenv("OPENCODE_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert mcp.opencode_config_path() == tmp_path / "xdg" / "opencode" / "opencode.json"


# ---------- dispatch ----------


def test_sync_dispatches_by_agent_id(monkeypatch):
    monkeypatch.setattr(mcp, "sync_gemini", lambda servers: "gemini-result")
    monkeypatch.setattr(mcp, "sync_cursor", lambda servers: "cursor-result")
    monkeypatch.setattr(mcp, "sync_codex", lambda servers: "codex-result")
    monkeypatch.setattr(mcp, "sync_opencode", lambda servers: "opencode-result")
    assert mcp.sync("gemini", []) == "gemini-result"
    assert mcp.sync("agent", []) == "cursor-result"
    assert mcp.sync("codex", []) == "codex-result"
    assert mcp.sync("opencode", []) == "opencode-result"


def test_sync_unsupported_agent_raises():
    with pytest.raises(ValueError):
        mcp.sync("agy", [])
    with pytest.raises(ValueError):
        mcp.sync("claude", [])


def test_canonical_mcp_support_covers_all_adapters():
    from secfoo.agents.registry import ADAPTERS

    assert set(mcp.CANONICAL_MCP_SUPPORT.keys()) == set(ADAPTERS.keys())
    assert mcp.CANONICAL_MCP_SUPPORT["claude"].mechanism == "per-run"
    assert mcp.CANONICAL_MCP_SUPPORT["copilot"].mechanism == "per-run"
    assert mcp.CANONICAL_MCP_SUPPORT["codex"].mechanism == "sync"
    assert mcp.CANONICAL_MCP_SUPPORT["gemini"].mechanism == "sync"
    assert mcp.CANONICAL_MCP_SUPPORT["agent"].mechanism == "sync"
    assert mcp.CANONICAL_MCP_SUPPORT["opencode"].mechanism == "sync"
    assert mcp.CANONICAL_MCP_SUPPORT["droid"].mechanism == "sync"
    assert mcp.CANONICAL_MCP_SUPPORT["devin"].mechanism == "sync"
    text = mcp.format_mcp_support_text()
    for agent_id in ADAPTERS:
        assert agent_id in text


def test_sync_gemini_reports_missing_cli_instead_of_crashing(monkeypatch):
    monkeypatch.setattr(mcp.shutil, "which", lambda name: None)

    def fail_if_called(cmd, **kwargs):
        raise AssertionError("should not run gemini when the CLI is missing")

    monkeypatch.setattr(mcp.subprocess, "run", fail_if_called)
    results = mcp.sync_gemini([STDIO_SERVER])

    assert len(results) == 1
    assert results[0].ok is False
    assert "gemini" in results[0].message


def test_sync_cursor_reports_missing_cli_before_writing_config(tmp_path, monkeypatch):
    cursor_path = tmp_path / "mcp.json"
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", cursor_path)
    monkeypatch.setattr(mcp.shutil, "which", lambda name: None)

    def fail_if_called(cmd, **kwargs):
        raise AssertionError("should not run agent when the CLI is missing")

    monkeypatch.setattr(mcp.subprocess, "run", fail_if_called)
    results = mcp.sync_cursor([STDIO_SERVER])

    assert len(results) == 1
    assert results[0].ok is False
    assert "agent" in results[0].message
    assert not cursor_path.exists()


def test_sync_launches_the_resolved_cli_path(tmp_path, monkeypatch):
    # On Windows npm installs `gemini.cmd`; shutil.which finds it but a bare
    # "gemini" passed to subprocess raises FileNotFoundError.
    monkeypatch.setattr(mcp.shutil, "which", lambda name: rf"C:\npm\{name}.CMD")
    monkeypatch.setattr(mcp, "CURSOR_MCP_CONFIG_PATH", tmp_path / "mcp.json")
    launched = []

    def fake_run(cmd, **kwargs):
        launched.append(cmd[0])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(mcp.subprocess, "run", fake_run)
    mcp.sync_gemini([STDIO_SERVER])
    mcp.sync_cursor([STDIO_SERVER])
    assert launched == [r"C:\npm\gemini.CMD", r"C:\npm\gemini.CMD", r"C:\npm\agent.CMD"]


# ---------- copilot: ephemeral per-invocation config ----------


def test_write_copilot_mcp_config_shapes_and_none(tmp_path, monkeypatch):
    config_path = tmp_path / "copilot-mcp-config.json"
    monkeypatch.setattr(mcp, "STORE_DIR", tmp_path)
    monkeypatch.setattr(mcp, "COPILOT_MCP_CONFIG_PATH", config_path)

    assert mcp.write_copilot_mcp_config([]) is None
    assert not config_path.exists()

    result = mcp.write_copilot_mcp_config([STDIO_SERVER, REMOTE_SERVER])
    assert result == config_path
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    assert payload["mcpServers"]["Atlassian-Rovo-MCP"] == {
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"],
        "tools": ["*"],
    }
    assert payload["mcpServers"]["example"] == {
        "type": "http",
        "url": "https://example.com/mcp",
        "headers": {"Authorization": "Bearer abc"},
        "tools": ["*"],
    }


def test_copilot_adapter_passes_additional_mcp_config_when_configured(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from secfoo.agents import copilot as copilot_mod
    from secfoo.agents.copilot import CopilotAdapter

    config_path = tmp_path / "copilot-mcp-config.json"
    monkeypatch.setattr(mcp, "STORE_DIR", tmp_path)
    monkeypatch.setattr(mcp, "COPILOT_MCP_CONFIG_PATH", config_path)
    monkeypatch.setattr(
        copilot_mod,
        "load_config",
        lambda: SimpleNamespace(mcp_servers=[STDIO_SERVER]),
    )
    monkeypatch.setattr(copilot_mod, "effective_servers", lambda s: list(s))

    cmd = CopilotAdapter().build_command("hi", workdir=tmp_path)
    assert cmd[-2:] == ["--additional-mcp-config", f"@{config_path}"]
    assert config_path.is_file()


# ---------- droid & devin: persistent JSON mcpServers merge ----------


def test_sync_droid_merges_and_preserves_existing(tmp_path, monkeypatch):
    droid_path = tmp_path / ".factory" / "mcp.json"
    droid_path.parent.mkdir(parents=True)
    droid_path.write_text(
        json.dumps({"mcpServers": {"custom": {"type": "stdio", "command": "echo"}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(mcp, "DROID_CONFIG_PATH", droid_path)

    results = mcp.sync("droid", [STDIO_SERVER, REMOTE_SERVER])
    assert [r.ok for r in results] == [True, True]
    data = json.loads(droid_path.read_text(encoding="utf-8"))
    assert "custom" in data["mcpServers"]
    assert data["mcpServers"]["Atlassian-Rovo-MCP"]["type"] == "stdio"
    assert data["mcpServers"]["Atlassian-Rovo-MCP"]["disabled"] is False
    assert data["mcpServers"]["example"]["url"] == "https://example.com/mcp"

    again = mcp.sync_droid([STDIO_SERVER])
    assert again == [mcp.SyncResult("Atlassian-Rovo-MCP", True, "already configured, skipped")]


def test_sync_devin_creates_config_and_handles_invalid_json(tmp_path, monkeypatch):
    devin_path = tmp_path / "devin" / "mcp_config.json"
    monkeypatch.setattr(mcp, "DEVIN_CONFIG_PATH", devin_path)

    results = mcp.sync("devin", [STDIO_SERVER, REMOTE_SERVER])
    assert [r.ok for r in results] == [True, True]
    data = json.loads(devin_path.read_text(encoding="utf-8"))
    assert data["mcpServers"]["Atlassian-Rovo-MCP"]["command"] == "npx"
    assert data["mcpServers"]["example"]["headers"] == {"Authorization": "Bearer abc"}

    if sys.platform != "win32":
        mode = stat.S_IMODE(devin_path.stat().st_mode)
        assert mode == 0o600

    devin_path.write_text("{not-json", encoding="utf-8")
    err = mcp.sync_devin([STDIO_SERVER])
    assert len(err) == 1 and err[0].ok is False


def test_cli_mcp_sync_copilot_says_per_run(monkeypatch):
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from secfoo.cli import app

    monkeypatch.setattr(
        "secfoo.cli.load_config",
        lambda: SimpleNamespace(mcp_servers=[STDIO_SERVER]),
    )
    res = CliRunner().invoke(app, ["mcp", "sync", "--agent", "copilot"])
    assert res.exit_code == 0
    assert "doesn't need syncing" in res.stdout
