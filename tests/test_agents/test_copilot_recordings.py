"""Replay the real Copilot CLI transcripts recorded for issue #116.

The fixtures under ``tests/fixtures/agents/copilot/1.0.117/`` were produced by
``scripts/record_agent.py`` against GitHub Copilot CLI 1.0.117. They contain
the actual stdout/stderr/exit code, with credentials and opaque provider IDs
redacted. These tests are the regression guard: if a flag or JSONL shape
drifts, one of these recordings stops parsing.
"""

from __future__ import annotations

import json
from pathlib import Path

from secfoo.agents.api import ApiAdapter
from secfoo.agents.copilot import CopilotAdapter
from secfoo.report.markdown import section
from secfoo.report.secret_scanning import extract_findings_register_rows

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agents" / "copilot" / "1.0.117"


def _recording(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def test_success_recording_parses_report_and_matches_cli_usage():
    data = _recording("success")
    assert data["agent"] == "copilot"
    assert data["cli_version"] == "1.0.117"
    assert data["status"] == "success"
    assert data["exit_code"] == 0
    assert data["skill"] == "secret-scanning"
    assert data["depth"] == "quick"
    assert data["argv"][:5] == ["copilot", "--output-format", "json", "--allow-all-tools", "--usage-output-file"]

    adapter = CopilotAdapter()
    report = adapter.extract_report(data["stdout"])
    assert report == data["raw_report"]
    assert "# Secret Scanning Report" in report
    assert section(report, "1. Executive Summary").strip()
    assert section(report, "3. Findings Register").strip()
    # The real "no findings" report is valid input for the dashboard parser.
    assert extract_findings_register_rows(report) == []

    details = data["usage_file"]["tokenDetails"]
    expected_input = sum(details[key]["tokenCount"] for key in ("input", "cache_read", "cache_write"))
    usage = adapter.usage_from_payload(data["usage_file"])
    assert usage.input_tokens == expected_input == data["usage"]["input_tokens"]
    assert usage.output_tokens == details["output"]["tokenCount"] == data["usage"]["output_tokens"]
    # Copilot bills premium requests / AI credits, not dollars. 1.0.117 does
    # print totalPremiumRequestCost, but treating it as USD would be a lie.
    assert data["usage_file"]["totalPremiumRequestCost"] is not None
    assert usage.cost_usd is None
    assert data["usage"]["cost_usd"] is None


def test_auth_failure_recording_maps_to_failed(fake_popen, tmp_path):
    data = _recording("auth_failure")
    assert data["status"] == "failed"
    assert data["exit_code"] == 1
    assert "Bad credentials" in data["stderr"]

    fake_popen(returncode=data["exit_code"], stdout=data["stdout"], stderr=data["stderr"])
    result = CopilotAdapter().run("prompt", workdir=tmp_path, timeout=60)
    assert result.status == "failed"
    assert result.exit_code == 1
    assert "401" in result.stderr
    assert result.raw_report == ""
    assert result.input_tokens is None


def test_timeout_recording_maps_to_timeout(fake_popen, tmp_path):
    data = _recording("timeout")
    assert data["status"] == "timeout"
    assert data["exit_code"] is None

    fake_popen(raise_timeout=True, stdout=data["stdout"], stderr=data["stderr"])
    result = CopilotAdapter().run("prompt", workdir=tmp_path, timeout=1)
    assert result.status == "timeout"
    assert result.timed_out is True
    assert result.exit_code is None
    assert result.raw_report == ""


def test_binary_not_found_recording_maps_to_binary_not_found(fake_popen, monkeypatch, tmp_path):
    data = _recording("binary_not_found")
    assert data["status"] == "binary_not_found"
    assert data["exit_code"] is None

    fake_popen()
    # `binary_available=False` only skips the fixture's PATH patch; copilot is
    # really installed here, so force the missing-binary condition explicitly.
    monkeypatch.setattr("secfoo.agents.base.shutil.which", lambda name: None)
    result = CopilotAdapter().run("prompt", workdir=tmp_path)
    assert result.status == "binary_not_found"
    assert "binary 'copilot' not found on PATH" in result.stderr
    assert result.raw_report == ""


def test_not_configured_is_the_api_adapters_status_not_a_cli_status(monkeypatch, tmp_path):
    """`not_configured` means no model key; CLI adapters report a missing
    binary as `binary_not_found` and bad credentials as `failed` instead."""
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    result = ApiAdapter().run("prompt", workdir=tmp_path)
    assert result.status == "not_configured"
    assert "No API key set" in result.stderr
