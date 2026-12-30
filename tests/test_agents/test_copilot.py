from __future__ import annotations

import json
import subprocess

import pytest

from secfoo.agents.base import AgentAdapter, AgentResult
from secfoo.agents.copilot import CopilotAdapter


def test_build_command(tmp_path):
    adapter = CopilotAdapter()
    cmd = adapter.build_command("hi", workdir=tmp_path)
    assert cmd[:5] == ["copilot", "--output-format", "json", "--allow-all-tools", "--usage-output-file"]
    assert cmd[5].endswith(".json")


def test_prompt_goes_to_stdin_not_argv(fake_popen, tmp_path):
    """On Windows `copilot` is a .bat shim; cmd.exe truncates a `-p` argv
    prompt at its first newline, so the prompt must be piped instead."""
    fake = fake_popen(stdout="ok", returncode=0)
    prompt = "line one\nline two"
    CopilotAdapter().run(prompt, workdir=tmp_path)
    assert fake.call_kwargs["stdin"] == subprocess.PIPE
    assert fake.stdin_input == prompt
    assert prompt not in fake.call_args[0]


def test_build_command_never_grants_unrestricted_paths_or_urls(tmp_path):
    """--allow-all-tools is required for non-interactive mode, but the
    broader --allow-all/--yolo/--allow-all-paths/--allow-all-urls escape
    hatches are a materially bigger grant (arbitrary filesystem/network
    access) that a read-only security review never needs.
    """
    adapter = CopilotAdapter()
    cmd = adapter.build_command("hi", workdir=tmp_path)
    for forbidden in ("--allow-all", "--yolo", "--allow-all-paths", "--allow-all-urls"):
        assert forbidden not in cmd


def test_binary_and_name():
    assert CopilotAdapter.binary == "copilot"
    assert CopilotAdapter.name == "copilot"


def test_extract_report_falls_back_to_raw_stdout_when_not_jsonl():
    adapter = CopilotAdapter()
    assert adapter.extract_report("# SAST Report\n...") == "# SAST Report\n..."


def test_extract_report_takes_main_agent_answer_not_builtin_subagent():
    """Event shapes captured from a real CLI 1.0.89 run (SECFOO-10): the
    built-in "security-review" subagent's messages carry an agentId and
    must not leak into (or interleave with) the report."""
    events = [
        {"type": "session.tools_updated", "data": {}},
        {"type": "assistant.message", "data": {"content": ""}},
        {"type": "subagent.started", "data": {"agentName": "security-review"}, "agentId": "sub-1"},
        {"type": "assistant.message", "data": {"content": "## Security Findings\n### Alert 1", "phase": "final_answer"},
         "agentId": "sub-1"},
        {"type": "assistant.message_delta", "data": {"deltaContent": "# Secret"}},
        {"type": "assistant.message", "data": {"content": "# Secret Scanning Report\n\n## 1. Executive Summary",
                                               "phase": "final_answer"}},
        {"type": "result", "exitCode": 0},
    ]
    stdout = "\n".join(json.dumps(e) for e in events)
    assert CopilotAdapter().extract_report(stdout) == "# Secret Scanning Report\n\n## 1. Executive Summary"


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85"])
def test_extract_report_keeps_an_answer_with_a_unicode_line_separator(separator):
    """Copilot writes these characters as they are: JSON.stringify does not
    escape them. The answer was dropped and an earlier message used instead."""
    answer = f"# SAST Report\n\nuser input{separator}reaches the query"
    stdout = "\n".join(
        json.dumps({"type": "assistant.message", "data": {"content": content}}, ensure_ascii=False)
        for content in ("Reading files.", answer)
    )
    assert CopilotAdapter().extract_report(stdout) == answer


def test_is_available_uses_binary_name(monkeypatch):
    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda name: "/usr/bin/copilot" if name == "copilot" else None)
    assert CopilotAdapter().is_available() is True


def test_is_available_false_when_binary_missing(monkeypatch):
    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda name: None)
    assert CopilotAdapter().is_available() is False


def test_run_success(fake_popen, tmp_path):
    fake_popen(stdout="# SAST Report\n\nfindings...", stderr="", returncode=0)
    adapter = CopilotAdapter()
    result = adapter.run("hi", workdir=tmp_path)
    assert result.status == "success"
    assert result.raw_report == "# SAST Report\n\nfindings..."


def test_run_timeout_does_not_raise(fake_popen, tmp_path):
    fake_popen(raise_timeout=True, stdout="partial", stderr="")
    adapter = CopilotAdapter()
    result = adapter.run("hi", workdir=tmp_path, timeout=1)
    assert result.status == "timeout"
    assert result.timed_out is True
    assert result.exit_code is None
    assert result.raw_report == ""


def test_usage_from_payload_counts_cached_input_and_missing_fields_stay_unknown():
    payload = {
        "tokenDetails": {
            "input": {"tokenCount": 100},
            "cache_read": {"tokenCount": 20},
            "cache_write": {"tokenCount": 3},
            "output": {"tokenCount": 7},
        }
    }
    assert CopilotAdapter.usage_from_payload(payload).input_tokens == 123
    assert CopilotAdapter.usage_from_payload(payload).output_tokens == 7
    # A missing field is unknown, not zero; a malformed value is unknown too.
    assert CopilotAdapter.usage_from_payload({"tokenDetails": {"input": {"tokenCount": 4}}}).input_tokens is None
    assert CopilotAdapter.usage_from_payload({"tokenDetails": "nope"}).output_tokens is None
    assert CopilotAdapter.usage_from_payload(None) == CopilotAdapter.usage_from_payload({})


def test_run_merges_usage_file_and_cleans_it_up(tmp_path, monkeypatch):
    """1.0.117 reports output tokens only in --usage-output-file, so run()
    has to read it after the process exits and remove the temp file."""
    usage_path = tmp_path / "usage.json"
    monkeypatch.setattr(CopilotAdapter, "_usage_path", lambda self: usage_path)

    def fake_base_run(self, prompt, *, workdir, timeout=None, prev_commit=None):
        # The real CLI writes the file while the child process runs, after
        # CopilotAdapter.run() has cleared the previous run's file.
        usage_path.write_text(
            json.dumps(
                {
                    "tokenDetails": {
                        "input": {"tokenCount": 10},
                        "cache_read": {"tokenCount": 2},
                        "cache_write": {"tokenCount": 0},
                        "output": {"tokenCount": 4},
                    },
                    "totalPremiumRequestCost": 1,
                }
            ),
            encoding="utf-8",
        )
        return AgentResult(
            agent=self.name,
            exit_code=0,
            stdout="ok",
            stderr="",
            duration_seconds=0.0,
            timed_out=False,
            status="success",
            raw_report="ok",
        )

    monkeypatch.setattr(AgentAdapter, "run", fake_base_run)

    result = CopilotAdapter().run("hi", workdir=tmp_path)
    assert result.status == "success"
    assert result.input_tokens == 12
    assert result.output_tokens == 4
    assert result.cost_usd is None
    assert not usage_path.exists()
