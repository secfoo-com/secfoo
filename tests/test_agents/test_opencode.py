from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from secfoo.agents import ADAPTERS, get_adapter
from secfoo.agents.codex import CodexAdapter
from secfoo.agents.opencode import OpenCodeAdapter, cli_major
from secfoo.cli import AgentId


@pytest.fixture(autouse=True)
def _installed_opencode_is_v2(monkeypatch):
    """Tests replay 2.3.0 transcripts; do not probe the developer's CLI."""
    monkeypatch.setattr(OpenCodeAdapter, "installed_major", lambda self: 2)


def test_registered_for_cli():
    assert ADAPTERS["opencode"] is OpenCodeAdapter
    assert isinstance(get_adapter("opencode"), OpenCodeAdapter)
    assert AgentId("opencode") is AgentId.OPENCODE


def test_build_command_is_noninteractive_and_does_not_auto_approve(tmp_path):
    command = OpenCodeAdapter().build_command("review", workdir=tmp_path)
    assert command == ["opencode", "run", "--standalone", "--format", "json"]
    assert "--auto" not in command
    assert "--pure" not in command  # removed in v2.3.0
    assert "--dir" not in command  # removed in v2.3.0; cwd is set by run()


@pytest.mark.parametrize(("major", "shown"), [(1, "1.x"), (None, "unrecognised version"), (3, "3.x")])
def test_run_fails_closed_without_launching_non_v2_cli(monkeypatch, fake_popen, tmp_path, major, shown):
    monkeypatch.setattr(OpenCodeAdapter, "installed_major", lambda self: major)
    fake = fake_popen()

    result = OpenCodeAdapter().run("review", workdir=tmp_path)

    assert result.status == "failed"
    assert result.exit_code is None
    assert "secfoo needs opencode 2.x (npm install -g @opencode/cli)" in result.stderr
    assert shown in result.stderr
    assert not hasattr(fake, "call_args")  # nothing was executed without a read-only policy


def test_cli_major_reads_the_npm_version_banner(monkeypatch):
    class Completed:
        stdout = "@opencode/cli/1.19.6 linux-x64 node-v22.0.0\n"
        stderr = ""

    monkeypatch.setattr("secfoo.agents.opencode.shutil.which", lambda name: "/usr/bin/opencode")
    monkeypatch.setattr("secfoo.agents.opencode.subprocess.run", lambda *args, **kwargs: Completed())
    assert cli_major("opencode") == 1


def test_run_sets_readonly_config_and_pipes_prompt(fake_popen, tmp_path, monkeypatch):
    monkeypatch.setenv("SECFOO_TEST_INHERITED", "present")
    monkeypatch.setenv("OPENCODE_CONFIG", "somewhere-else.json")
    fake = fake_popen(stdout='{"type":"text","part":{"text":"report"}}', returncode=0)
    result = OpenCodeAdapter().run("review\nfiles", workdir=tmp_path)
    assert result.raw_report == "report"
    assert fake.call_kwargs["stdin"] == subprocess.PIPE
    assert fake.stdin_input == "review\nfiles"
    env = fake.call_kwargs["env"]
    assert env["SECFOO_TEST_INHERITED"] == "present"
    config_path = Path(env["OPENCODE_CONFIG"])
    assert config_path.is_file()
    rules = json.loads(config_path.read_text(encoding="utf-8"))["permissions"]
    assert rules[0] == {"action": "*", "resource": "*", "effect": "deny"}
    assert {(rule["action"], rule["effect"]) for rule in rules[1:]} == {
        ("read", "allow"), ("glob", "allow"), ("grep", "allow")
    }


def test_other_adapters_still_inherit_environment_by_default(fake_popen, tmp_path):
    fake = fake_popen(stdout="report", returncode=0)
    CodexAdapter().run("review", workdir=tmp_path)
    assert "env" not in fake.call_kwargs


def test_json_events_extract_report_and_accumulate_usage(fake_popen, tmp_path):
    stdout = "\n".join([
        json.dumps({"type": "text", "part": {"text": "First"}}),
        json.dumps({"type": "step_finish", "part": {"tokens": {"input": 12, "output": 3}, "cost": 0.1}}),
        json.dumps({"type": "text", "part": {"text": "Second"}}),
        json.dumps({"type": "step_finish", "part": {"tokens": {"input": 8, "output": 2}, "cost": 0.2}}),
    ])
    fake_popen(stdout=stdout, returncode=0)
    result = OpenCodeAdapter().run("review", workdir=tmp_path)
    assert result.raw_report == "First\nSecond"
    assert (result.input_tokens, result.output_tokens) == (20, 5)
    assert abs(result.cost_usd - 0.3) < 1e-9


def test_unrecognized_output_is_preserved_and_usage_unknown():
    adapter = OpenCodeAdapter()
    assert adapter.extract_report("not json") == "not json"
    assert adapter.extract_usage("not json").input_tokens is None
