from __future__ import annotations

import pytest

from secfoo.settings import ConfigError, load_config


def test_load_config_missing_file_returns_empty(tmp_path):
    cfg = load_config(tmp_path / "does-not-exist.toml")
    assert cfg.defaults.agent is None
    assert cfg.mcp_servers == []


def test_load_config_parses_defaults(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[defaults]\nagent = "gemini"\ndepth = "standard"\ntimeout = 900\n')
    cfg = load_config(path)
    assert cfg.defaults.agent == "gemini"
    assert cfg.defaults.depth == "standard"
    assert cfg.defaults.timeout == 900


def test_load_config_parses_ci_gate_defaults(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[defaults]\nfail_on = "high"\nmax_cost_usd = 2\n')
    cfg = load_config(path)
    assert cfg.defaults.fail_on == "high"
    assert cfg.defaults.max_cost_usd == 2.0


def test_load_config_gate_defaults_are_none_when_absent(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[defaults]\nagent = "claude"\n')
    cfg = load_config(path)
    assert cfg.defaults.fail_on is None
    assert cfg.defaults.max_cost_usd is None


@pytest.mark.parametrize(
    "body",
    ['[defaults]\nfail_on = "severe"\n', "[defaults]\nmax_cost_usd = 0\n", "[defaults]\nmax_cost_usd = true\n"],
)
def test_load_config_rejects_invalid_gate_defaults(tmp_path, body):
    path = tmp_path / "config.toml"
    path.write_text(body)
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_parses_stdio_mcp_server(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[[mcp_servers]]
name = "Atlassian-Rovo-MCP"
command = "npx"
args = ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"]
"""
    )
    cfg = load_config(path)
    assert len(cfg.mcp_servers) == 1
    server = cfg.mcp_servers[0]
    assert server.name == "Atlassian-Rovo-MCP"
    assert server.command == "npx"
    assert server.args == ["-y", "mcp-remote@latest", "https://mcp.atlassian.com/v1/mcp/authv2"]
    assert server.url is None


def test_load_config_parses_remote_mcp_server(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[[mcp_servers]]
name = "example"
url = "https://example.com/mcp"
transport = "http"
headers = { Authorization = "Bearer abc" }
"""
    )
    cfg = load_config(path)
    server = cfg.mcp_servers[0]
    assert server.url == "https://example.com/mcp"
    assert server.transport == "http"
    assert server.headers == {"Authorization": "Bearer abc"}
    assert server.command is None


def test_mcp_server_requires_exactly_one_of_command_or_url(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[[mcp_servers]]\nname = "bad"\n')
    with pytest.raises(ConfigError):
        load_config(path)

    path.write_text('[[mcp_servers]]\nname = "bad"\ncommand = "npx"\nurl = "https://x"\n')
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_rejects_duplicate_server_names(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[[mcp_servers]]
name = "dup"
command = "npx"

[[mcp_servers]]
name = "dup"
command = "npx"
"""
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_missing_name_raises(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[[mcp_servers]]\ncommand = "npx"\n')
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_invalid_toml_raises_config_error(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("this is not [ valid toml")
    with pytest.raises(ConfigError):
        load_config(path)


def test_per_agent_models(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[agents.claude]\nmodel = "claude-model"\n[agents.agent]\nmodel = "cursor-model"\n')
    assert load_config(path).agent_models == {"claude": "claude-model", "agent": "cursor-model"}


def test_per_agent_max_input_tokens(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[agents.api]\nmax_input_tokens = 150000\n")
    assert load_config(path).agent_max_input_tokens == {"api": 150000}


@pytest.mark.parametrize("value", ["0", "-1", "1.5", '"150000"', "true"])
def test_invalid_max_input_tokens_is_rejected(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[agents.api]\nmax_input_tokens = {value}\n")
    with pytest.raises(ConfigError, match="positive integer"):
        load_config(path)


@pytest.mark.parametrize("value", [0, 5, 40])
def test_per_agent_tool_call_budget(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[agents.api]\ntool_call_budget = {value}\n")
    assert load_config(path).agent_tool_call_budget == {"api": value}


def test_tool_call_budget_is_unset_by_default(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[agents.api]\nmax_input_tokens = 150000\n")
    assert load_config(path).agent_tool_call_budget == {}


@pytest.mark.parametrize("value", ["-1", "1.5", '"20"', "true"])
def test_invalid_tool_call_budget_is_rejected(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[agents.api]\ntool_call_budget = {value}\n")
    with pytest.raises(ConfigError, match=r"agents\.api\.tool_call_budget must be a non-negative integer"):
        load_config(path)


@pytest.mark.parametrize("value", ['""', '"   "', '42', 'false', '[]'])
def test_invalid_agent_model_is_rejected(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[agents.claude]\nmodel = {value}\n")
    with pytest.raises(ConfigError, match="non-empty string"):
        load_config(path)


def test_load_config_defaults_context_absent_is_empty_list(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[defaults]\nagent = "claude"\n')
    cfg = load_config(path)
    assert cfg.defaults.context == []


def test_load_config_parses_defaults_context(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[defaults]\ncontext = ["https://wiki.example.com/p", "docs/design.md"]\n')
    cfg = load_config(path)
    assert cfg.defaults.context == ["https://wiki.example.com/p", "docs/design.md"]


@pytest.mark.parametrize("value", ['"https://wiki.example.com"', "42", "true", "{ key = 'val' }"])
def test_load_config_rejects_non_list_defaults_context(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[defaults]\ncontext = {value}\n")
    with pytest.raises(ConfigError, match="defaults.context"):
        load_config(path)


@pytest.mark.parametrize("value", ["[42]", '[""]', '["   "]', "[true]"])
def test_load_config_rejects_invalid_elements_in_defaults_context(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f"[defaults]\ncontext = {value}\n")
    with pytest.raises(ConfigError, match="defaults.context"):
        load_config(path)


def test_load_config_parses_mcp_server_hosts(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[[mcp_servers]]
name = "atlassian"
command = "npx"
hosts = ["wiki.internal.example", " *.Atlassian.Net ", "WIKI.INTERNAL.EXAMPLE"]
"""
    )
    cfg = load_config(path)
    assert cfg.mcp_servers[0].hosts == ["wiki.internal.example", "*.atlassian.net"]


def test_load_config_mcp_server_hosts_default_empty(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[[mcp_servers]]
name = "atlassian"
command = "npx"
"""
    )
    cfg = load_config(path)
    assert cfg.mcp_servers[0].hosts == []
    assert cfg.mcp_servers[0].tools == []


def test_load_config_parses_mcp_server_tools_allowlist(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[[mcp_servers]]\nname = "atlassian"\ncommand = "npx"\ntools = [" getConfluencePage ", "search"]\n')
    assert load_config(path).mcp_servers[0].tools == ["getConfluencePage", "search"]


@pytest.mark.parametrize("value", ['"search"', "[1]", '[""]', "{ a = 1 }"])
def test_load_config_rejects_an_invalid_mcp_server_tools_allowlist(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(f'[[mcp_servers]]\nname = "atlassian"\ncommand = "npx"\ntools = {value}\n')
    with pytest.raises(ConfigError, match=r"mcp_servers\.atlassian\.tools"):
        load_config(path)


@pytest.mark.parametrize("value", ['"wiki.example.com"', "42", "true", "{ key = 'val' }"])
def test_load_config_rejects_non_list_mcp_server_hosts(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
[[mcp_servers]]
name = "atlassian"
command = "npx"
hosts = {value}
"""
    )
    with pytest.raises(ConfigError, match=r"mcp_servers\.atlassian\.hosts"):
        load_config(path)


@pytest.mark.parametrize(
    "element",
    [
        '"https://wiki.example.com"',
        '"user@example.com"',
        '"foo bar.com"',
        '"*example.com"',
        '"*."',
        '""',
        '"   "',
        "42",
        "true",
    ],
)
def test_load_config_rejects_invalid_elements_in_mcp_server_hosts(tmp_path, element):
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
[[mcp_servers]]
name = "atlassian"
command = "npx"
hosts = [{element}]
"""
    )
    with pytest.raises(ConfigError, match=r"mcp_servers\.atlassian\.hosts"):
        load_config(path)
