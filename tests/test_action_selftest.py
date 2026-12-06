"""Tests for #108: hidden `fake` agent adapter, `action.yml`, and self-test workflow."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from secfoo.agents.registry import ADAPTERS, get_adapter
from secfoo.cli import app

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ci"
runner = CliRunner()


def test_fake_agent_hidden_unless_env_flag_set(monkeypatch):
    assert "fake" not in ADAPTERS
    monkeypatch.delenv("SECFOO_FAKE_AGENT", raising=False)
    with pytest.raises(ValueError, match="unknown agent id"):
        get_adapter("fake")

    monkeypatch.setenv("SECFOO_FAKE_AGENT", "1")
    adapter = get_adapter("fake")
    assert adapter.name == "fake"
    assert adapter.is_available() is True


@pytest.mark.parametrize(
    ("report_name", "status", "cost_usd", "extra_flags", "expected_code"),
    [
        ("canned_report_clean.md", "success", "0.02", ["--fail-on", "high", "--max-cost", "0.50"], 0),
        ("canned_report_clean.md", "failed", "", [], 1),
        ("canned_report_high.md", "success", "0.02", ["--fail-on", "high"], 2),
        ("canned_report_clean.md", "success", "1.25", ["--max-cost", "0.50"], 3),
    ],
)
def test_cli_fake_agent_exit_codes_0_1_2_3(
    tmp_path: Path,
    monkeypatch,
    report_name: str,
    status: str,
    cost_usd: str,
    extra_flags: list[str],
    expected_code: int,
):
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.runner.ensure_store_dirs", lambda: None)
    monkeypatch.setattr("secfoo.runner.run_dir", lambda run_uuid: tmp_path / "reports" / run_uuid)
    monkeypatch.setattr("secfoo.runner._try_cloud_sync", lambda repo, run_uuid: None)

    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hi')\n", encoding="utf-8")

    monkeypatch.setenv("SECFOO_FAKE_AGENT", "1")
    monkeypatch.setenv("SECFOO_FAKE_REPORT_FILE", str(FIXTURES / report_name))
    monkeypatch.setenv("SECFOO_FAKE_STATUS", status)
    if cost_usd:
        monkeypatch.setenv("SECFOO_FAKE_COST_USD", cost_usd)
    else:
        monkeypatch.delenv("SECFOO_FAKE_COST_USD", raising=False)

    res = runner.invoke(
        app,
        [
            "run",
            "--agent",
            "fake",
            "--skill",
            "sast",
            "--target",
            str(target),
            "--json",
            "--rescan",
            *extra_flags,
        ],
    )
    assert res.exit_code == expected_code, res.output
    doc = json.loads(res.stdout)
    assert doc["agent"] == "fake"


def test_action_yml_and_selftest_workflow_structure():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert "comment" in action["inputs"]
    assert "cache" in action["inputs"]
    raw_action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "<!-- secfoo -->" in raw_action
    assert "actions/cache@v4" in raw_action

    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "action-selftest.yml").read_text(encoding="utf-8"))
    assert set(wf["jobs"].keys()) == {"exit-0-clean", "exit-1-failed", "exit-2-findings", "exit-3-cost"}
