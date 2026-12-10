"""Model discovery, caching, pre-run validation, precedence, and UI/cost display (#111)."""
from __future__ import annotations

import json
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from secfoo.agents import models as models_module
from secfoo.agents.base import UnsupportedModelError
from secfoo.agents.models import ModelInfo, discover_models, validate_model_selection
from secfoo.agents.registry import ADAPTERS, get_adapter
from secfoo.cli import app
from secfoo.runner import RunOutcome
from secfoo.settings import (
    ConfigError,
    SecfooConfig,
    get_config_value,
    load_config,
    resolve_model,
    set_config_value,
)
from secfoo.storage.repository import RunRepository
from secfoo.web.app import create_app

MODEL_FLAGS = {
    "claude": "--model", "codex": "--model", "gemini": "--model",
    "copilot": "--model", "agent": "--model", "droid": "-m", "opencode": "-m",
}

cli_runner = CliRunner()


@pytest.mark.parametrize("agent_id", ADAPTERS)
def test_model_selection_command_contract(agent_id, tmp_path):
    adapter = get_adapter(agent_id)
    baseline = adapter.build_command("review this\ncarefully", workdir=tmp_path)
    adapter.configure_model(None)
    assert adapter.build_command("review this\ncarefully", workdir=tmp_path) == baseline
    model = "custom-model;$(touch sentinel)"
    if agent_id in MODEL_FLAGS:
        adapter.configure_model(model)
        command = adapter.build_command("review this\ncarefully", workdir=tmp_path)
        i = command.index(MODEL_FLAGS[agent_id])
        assert command[i + 1] == model
        assert command[:i] + command[i + 2:] == baseline
        assert get_adapter(agent_id).model is None
    elif agent_id == "api":
        adapter.configure_model(model)
        assert adapter.model == model
        assert adapter.build_command("review", workdir=tmp_path) == []
    else:
        with pytest.raises(UnsupportedModelError, match="does not support model selection"):
            adapter.configure_model(model)
        assert adapter.model is None
        assert adapter.build_command("review this\ncarefully", workdir=tmp_path) == baseline


@pytest.mark.parametrize("agent_id", MODEL_FLAGS)
def test_selected_model_preserves_stdin_and_process_options(agent_id, tmp_path, fake_popen):
    adapter = get_adapter(agent_id)
    adapter.configure_model("test-model")
    fake = fake_popen()
    adapter.run("multi\nline prompt", workdir=tmp_path, timeout=23)
    command = fake.call_args[0]
    assert command[command.index(MODEL_FLAGS[agent_id]) + 1] == "test-model"
    assert fake.call_kwargs["cwd"] == tmp_path
    assert fake.call_kwargs["start_new_session"] is True
    assert fake.stdin_input == ("multi\nline prompt" if adapter.prompt_via_stdin else None)


def test_list_models_all_adapters_curated_or_empty(monkeypatch):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("secfoo.agents.models.shutil.which", lambda name: None)

    for agent_id in ADAPTERS:
        found = get_adapter(agent_id).list_models()
        if agent_id in ("agy", "devin", "api"):
            assert found == []
        else:
            assert found
            assert all(m.source == "curated" and m.verified_at for m in found)


@pytest.mark.parametrize(
    ("agent_id", "stdout", "expected_id"),
    [
        ("opencode", "anthropic/claude-sonnet-4-5\nopenai/gpt-5\n", "anthropic/claude-sonnet-4-5"),
        ("codex", "gpt-5.4\no3\n", "gpt-5.4"),
        ("copilot", "gpt-5\nclaude-sonnet-4.5\n", "gpt-5"),
        ("agent", "auto\nclaude-4.5-sonnet\n", "auto"),
        ("droid", "claude-sonnet-4-5-20250929\n", "claude-sonnet-4-5-20250929"),
    ],
)
def test_list_models_cli_discovery(monkeypatch, agent_id, stdout, expected_id):
    monkeypatch.setattr("secfoo.agents.models.shutil.which", lambda name: f"/usr/bin/{name}")

    def fake_run(cmd, **kwargs):
        return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr("secfoo.agents.models.subprocess.run", fake_run)
    found = get_adapter(agent_id).list_models()
    assert found[0].id == expected_id
    assert found[0].source == "cli"
    assert found[0].is_live is True


def test_list_models_provider_apis(monkeypatch):
    monkeypatch.setattr("secfoo.agents.models.shutil.which", lambda name: None)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-test")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test")

    def fake_http_get(url, headers):
        if url.startswith("https://api.anthropic.com/"):
            return {"data": [{"id": "claude-sonnet-4-6", "display_name": "Claude Sonnet 4.6"}]}
        if url.startswith("https://api.openai.com/"):
            return {"data": [{"id": "gpt-5.4"}, {"id": "o3"}]}
        if url.startswith("https://generativelanguage.googleapis.com/"):
            return {
                "models": [
                    {"name": "models/gemini-2.5-pro", "displayName": "Gemini 2.5 Pro", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
                ]
            }
        return None

    monkeypatch.setattr("secfoo.agents.models._http_get_json", fake_http_get)

    claude_ids = [m.id for m in get_adapter("claude").list_models()]
    assert "claude-sonnet-4-6" in claude_ids
    assert "sonnet" in claude_ids

    codex_models = get_adapter("codex").list_models()
    assert [m.id for m in codex_models] == ["gpt-5.4", "o3"]
    assert all(m.source == "provider" for m in codex_models)

    gemini_models = get_adapter("gemini").list_models()
    assert [m.id for m in gemini_models] == ["gemini-2.5-pro"]
    assert gemini_models[0].source == "provider"


def test_api_adapter_filters_litellm_by_present_keys(monkeypatch):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    fake_litellm = types.SimpleNamespace(
        model_cost={
            "gpt-4.1-mini": {"litellm_provider": "openai", "mode": "chat"},
            "ft:gpt-3.5-turbo": {"litellm_provider": "openai", "mode": "chat"},
            "text-embedding-3-small": {"litellm_provider": "openai", "mode": "embedding"},
            "claude-sonnet-4-5": {"litellm_provider": "anthropic", "mode": "chat"},
            "gemini/gemini-2.5-flash": {"litellm_provider": "gemini", "mode": "chat"},
        }
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    assert get_adapter("api").list_models() == []

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    openai_only = get_adapter("api").list_models()
    assert [m.id for m in openai_only] == ["openai/gpt-4.1-mini"]
    assert openai_only[0].source == "litellm"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
    both = [m.id for m in get_adapter("api").list_models()]
    assert both == ["anthropic/claude-sonnet-4-5", "openai/gpt-4.1-mini"]


def test_models_cache_24h_ttl_and_refresh(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.config.STORE_DIR", tmp_path)
    calls = 0

    class _CountingAdapter(get_adapter("codex").__class__):
        def list_models(self):
            nonlocal calls
            calls += 1
            return [ModelInfo(id=f"model-v{calls}", display_name=f"Model {calls}", source="provider")]

    adapter = _CountingAdapter()
    first = discover_models(adapter)
    second = discover_models(adapter)
    assert calls == 1
    assert first == second == [ModelInfo(id="model-v1", display_name="Model 1", source="provider")]

    refreshed = discover_models(adapter, refresh=True)
    assert calls == 2
    assert refreshed[0].id == "model-v2"

    # Expire the cache manually (>24h ago) and verify re-fetch.
    cache_path = models_module.models_cache_path()
    data = json.loads(cache_path.read_text(encoding="utf-8"))
    data["codex"]["fetched_at"] = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    cache_path.write_text(json.dumps(data), encoding="utf-8")

    expired = discover_models(adapter)
    assert calls == 3
    assert expired[0].id == "model-v3"


def test_validate_model_selection_live_curated_and_unsupported():
    live_models = [
        ModelInfo(id="claude-sonnet-4-6", source="provider"),
        ModelInfo(id="claude-opus-4-6", source="provider"),
        ModelInfo(id="claude-haiku-4-5", source="provider"),
        ModelInfo(id="gpt-5", source="provider"),
    ]
    bad = validate_model_selection("claude", "claude-sonet-4-6", models=live_models, supports_model=True)
    assert not bad.ok
    assert "claude-sonnet-4-6" in bad.suggestions
    assert len(bad.suggestions) == 3
    assert "secfoo models --agent claude" in (bad.message or "")

    curated_only = [ModelInfo(id="gpt-5.4", source="curated", verified_at="2026-11-29")]
    warn = validate_model_selection("codex", "custom-model", models=curated_only, supports_model=True)
    assert warn.ok is True
    assert warn.is_warning is True

    unsupported = validate_model_selection("agy", "anything", models=[], supports_model=False)
    assert unsupported.ok is False


def test_run_rejects_unknown_live_model_and_allows_unchecked(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.config.STORE_DIR", tmp_path)
    monkeypatch.setattr("secfoo.cli.load_config", lambda: SecfooConfig(defaults=types.SimpleNamespace(
        agent="claude", depth="quick", timeout=None, exclude=[], fail_on=None, max_cost_usd=None, context=[]
    ), mcp_servers=[]))
    live = [
        ModelInfo(id="claude-sonnet-4-6", source="provider"),
        ModelInfo(id="claude-opus-4-6", source="provider"),
        ModelInfo(id="claude-haiku-4-5", source="provider"),
    ]
    monkeypatch.setattr("secfoo.cli.discover_models", lambda adapter, refresh=False: live)
    captured = {}
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kw: captured.update(kw) or [])

    bad = cli_runner.invoke(app, ["run", "--skill", "sast", "--agent", "claude", "--model", "claude-sonet-4-6"])
    assert bad.exit_code == 1
    assert "claude-sonnet-4-6" in bad.output
    assert "execute" not in captured

    bypassed = cli_runner.invoke(
        app, ["run", "--skill", "sast", "--agent", "claude", "--model", "claude-sonet-4-6", "--model-unchecked"]
    )
    assert bypassed.exit_code == 0, bypassed.output
    assert captured["model"] == "claude-sonet-4-6"


@pytest.mark.parametrize("agent_id", ["agy", "devin"])
def test_run_explicit_model_errors_for_unsupported_agents(monkeypatch, agent_id):
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kw: pytest.fail("must not run"))
    result = cli_runner.invoke(app, ["run", "--skill", "sast", "--agent", agent_id, "--model", "some-model"])
    assert result.exit_code == 1
    assert "does not support model selection" in result.output


def test_four_level_model_precedence_and_config_set_get(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text("# Keep comment\n[defaults]\nagent = \"claude\"\n", encoding="utf-8")

    set_config_value("agents.claude.model", "agent-default", path=cfg_path)
    set_config_value("skills.sast.model", "skill-sast", path=cfg_path)
    set_config_value("agents.claude.skills.sast.model", "claude-sast", path=cfg_path)
    set_config_value("skills.secret-scanning.model", "cheap-secret", path=cfg_path)

    assert "# Keep comment" in cfg_path.read_text(encoding="utf-8")
    assert get_config_value("agents.claude.model", path=cfg_path) == "agent-default"
    assert get_config_value("skills.sast.model", path=cfg_path) == "skill-sast"
    assert get_config_value("agents.claude.skills.sast.model", path=cfg_path) == "claude-sast"

    cfg = load_config(cfg_path)
    # 1. --model wins over everything
    assert resolve_model(cfg, agent_id="claude", skill_id="sast", cli_model="cli-win") == ("cli-win", "cli")
    # 2. agent+skill wins over skill and agent
    assert resolve_model(cfg, agent_id="claude", skill_id="sast") == ("claude-sast", "agent_skill")
    # 3. skill wins over agent
    assert resolve_model(cfg, agent_id="claude", skill_id="secret-scanning") == ("cheap-secret", "skill")
    # 4. agent wins over default
    assert resolve_model(cfg, agent_id="claude", skill_id="threat-modeling") == ("agent-default", "agent")
    # 5. default when nothing matches
    assert resolve_model(cfg, agent_id="codex", skill_id="threat-modeling") == (None, "default")

    # CLI `config set` and `config get`
    monkeypatch.setattr("secfoo.settings.CONFIG_PATH", cfg_path)
    monkeypatch.setattr("secfoo.cli.CONFIG_PATH", cfg_path)
    assert cli_runner.invoke(app, ["config", "set", "agents.codex.model", "gpt-5.4"]).exit_code == 0
    got = cli_runner.invoke(app, ["config", "get", "agents.codex.model"])
    assert got.exit_code == 0
    assert "gpt-5.4" in got.output


def test_models_command_json_and_table(monkeypatch, tmp_path):
    monkeypatch.setattr("secfoo.config.STORE_DIR", tmp_path)
    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda b: "/usr/bin/claude" if b == "claude" else None)
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    res_json = cli_runner.invoke(app, ["models", "--json"])
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    assert [a["agent"] for a in data["agents"]] == ["claude"]
    assert data["agents"][0]["models"]

    res_table = cli_runner.invoke(app, ["models", "--agent", "claude"])
    assert res_table.exit_code == 0
    assert "curated (unverified" in res_table.output

    res_agy = cli_runner.invoke(app, ["models", "--agent", "agy"])
    assert res_agy.exit_code == 0
    assert "not supported" in res_agy.output


def test_model_shown_in_cli_json_cost_and_dashboard(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/org/app", "org/app", "github")
        aid = repo.create_assessment(project_id=pid, assessment_type="internal", status="in_progress")
        r1 = repo.create_run(
            project_id=pid, assessment_id=aid, skill_id="sast", skill_name="SAST",
            agent_id="api", confluence_urls=[], model="openai/gpt-4.1-mini",
        )
        repo.complete_run(
            r1, status="success", exit_code=0, duration_seconds=2.0, report_path=None,
            prompt_path=None, stderr_excerpt=None, input_tokens=100, output_tokens=50, cost_usd=0.12,
        )
        r2 = repo.create_run(
            project_id=pid, assessment_id=aid, skill_id="secret-scanning", skill_name="Secret Scanning",
            agent_id="claude", confluence_urls=[], model=None,
        )
        repo.complete_run(
            r2, status="success", exit_code=0, duration_seconds=1.0, report_path=None,
            prompt_path=None, stderr_excerpt=None, input_tokens=50, output_tokens=20, cost_usd=0.05,
        )

    listed = cli_runner.invoke(app, ["list"], env={"COLUMNS": "200"})
    assert listed.exit_code == 0
    assert "openai/gpt-4.1-mini" in listed.output

    shown = cli_runner.invoke(app, ["show", r1], env={"COLUMNS": "200"})
    assert shown.exit_code == 0
    assert "openai/gpt-4.1-mini" in shown.output

    cost_res = cli_runner.invoke(app, ["cost", "--by", "model"], env={"COLUMNS": "200"})
    assert cost_res.exit_code == 0
    assert "openai/gpt-4.1-mini" in cost_res.output
    assert "(default)" in cost_res.output
    assert "$0.12" in cost_res.output

    client = TestClient(create_app())
    assert "openai/gpt-4.1-mini" in client.get(f"/runs/{r1}").text
    assert "CLI default" in client.get(f"/runs/{r2}").text
    assert "openai/gpt-4.1-mini" in client.get(f"/projects/{pid}").text
    assert "openai/gpt-4.1-mini" in client.get(f"/assessments/{aid}").text

    ov_model = client.get("/?spend=model")
    assert ov_model.status_code == 200
    assert "AI spend by model" in ov_model.text
    assert "openai/gpt-4.1-mini" in ov_model.text

    # `secfoo run --json` includes `model` per run
    monkeypatch.setattr(
        "secfoo.cli.execute_runs",
        lambda **kw: [
            RunOutcome(
                run_uuid="u1", skill_id="sast", skill_name="SAST", agent_id="api",
                status="success", exit_code=0, duration_seconds=1.0, report_path=None,
                model="openai/gpt-4.1-mini",
            )
        ],
    )
    monkeypatch.setattr("secfoo.cli.discover_models", lambda a, refresh=False: [ModelInfo(id="openai/gpt-4.1-mini", source="litellm")])
    run_json = cli_runner.invoke(app, ["run", "--skill", "sast", "--agent", "api", "--model", "openai/gpt-4.1-mini", "--json"])
    assert run_json.exit_code == 0, run_json.output
    doc = json.loads(run_json.output)
    assert doc["runs"][0]["model"] == "openai/gpt-4.1-mini"


def test_run_passes_per_skill_models_when_skills_differ(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        '[defaults]\nagent = "claude"\n'
        '[skills.secret-scanning]\nmodel = "claude-haiku-4-5"\n'
        '[agents.claude.skills.threat-modeling]\nmodel = "claude-opus-4-6"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("secfoo.cli.load_config", lambda: load_config(cfg_path))
    monkeypatch.setattr(
        "secfoo.cli.discover_models",
        lambda a, refresh=False: [
            ModelInfo(id="claude-haiku-4-5", source="provider"),
            ModelInfo(id="claude-opus-4-6", source="provider"),
        ],
    )
    captured = {}
    monkeypatch.setattr("secfoo.cli.execute_runs", lambda **kw: captured.update(kw) or [])

    res = cli_runner.invoke(app, ["run", "--skill", "secret-scanning", "--skill", "threat-modeling"])
    assert res.exit_code == 0, res.output
    assert captured["models_by_skill"] == {
        "secret-scanning": "claude-haiku-4-5",
        "threat-modeling": "claude-opus-4-6",
    }


def test_settings_validation_for_skill_and_agent_skill_models(tmp_path):
    bad_cases = [
        '[skills]\nsast = "not-a-table"\n',
        '[skills.sast]\nmodel = ""\n',
        '[agents.claude]\nskills = "not-a-table"\n',
        '[agents.claude.skills]\nsast = "not-a-table"\n',
        '[agents.claude.skills.sast]\nmodel = "   "\n',
    ]
    for idx, content in enumerate(bad_cases):
        p = tmp_path / f"bad_{idx}.toml"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigError, match="must be"):
            load_config(p)


def test_config_set_get_typed_values_and_errors(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.toml"
    set_config_value("defaults.timeout", "900", path=cfg_path)
    set_config_value("defaults.max_cost_usd", "1.5", path=cfg_path)
    set_config_value("memory.enabled", "false", path=cfg_path)
    set_config_value("defaults.timeout", "1200", path=cfg_path)

    assert get_config_value("defaults.timeout", path=cfg_path) == 1200
    assert get_config_value("defaults.max_cost_usd", path=cfg_path) == 1.5
    assert get_config_value("memory.enabled", path=cfg_path) is False
    assert get_config_value("defaults.nonexistent", path=cfg_path) is None

    for key, val in [("badkey", "1"), ("defaults.timeout", "abc"), ("defaults.max_cost_usd", "xyz"), ("memory.enabled", "maybe")]:
        with pytest.raises(ConfigError):
            set_config_value(key, val, path=cfg_path)

    monkeypatch.setattr("secfoo.settings.CONFIG_PATH", cfg_path)
    monkeypatch.setattr("secfoo.cli.CONFIG_PATH", cfg_path)
    assert cli_runner.invoke(app, ["config", "get", "defaults.missing"]).exit_code == 1
    assert cli_runner.invoke(app, ["config", "set", "defaults.timeout", "notanint"]).exit_code == 1


def test_config_set_writes_tool_call_budget_as_an_integer(tmp_path):
    cfg_path = tmp_path / "config.toml"
    set_config_value("agents.api.tool_call_budget", "5", path=cfg_path)

    assert get_config_value("agents.api.tool_call_budget", path=cfg_path) == 5
    assert load_config(cfg_path).agent_tool_call_budget == {"api": 5}
    with pytest.raises(ConfigError, match="tool_call_budget must be an integer"):
        set_config_value("agents.api.tool_call_budget", "lots", path=cfg_path)


def test_models_edge_cases_cache_corrupt_and_cli_errors(tmp_path, monkeypatch):
    monkeypatch.setattr("secfoo.config.STORE_DIR", tmp_path)
    cache_path = models_module.models_cache_path()
    cache_path.write_text("{corrupt", encoding="utf-8")

    # Non-HTTPS URL rejected without network
    assert models_module._http_get_json("http://example.com", {}) is None

    # CLI failure returns None
    monkeypatch.setattr("secfoo.agents.models.shutil.which", lambda b: "/usr/bin/" + b)
    monkeypatch.setattr("secfoo.agents.models.subprocess.run", lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout="err"))
    assert models_module.run_cli_models_command("opencode", ["models"]) is None

    # Blank / header-only CLI lines ignored
    parsed = models_module.parse_plain_model_lines("# header\nMODEL\n---\ngpt-5\ngpt-5\n")
    assert [m.id for m in parsed] == ["gpt-5"]

    # Cache recovers from corrupt file
    adapter = get_adapter("opencode")
    found = discover_models(adapter)
    assert found and all(m.source == "curated" for m in found)
