"""Tests for #244: Grok Build (formerly Cursor) automations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secfoo.automations.engine import DelegateOutcome, execute_hook
from secfoo.automations.hosts.adapters import parse_for_host, render_for_host
from secfoo.automations.hosts.base import HookResult
from secfoo.automations.manager import disable_recipe, enable_recipe

ROOT = Path(__file__).resolve().parents[2]
GROK_FIXTURES = ROOT / "tests" / "fixtures" / "hooks" / "grok_build"


@pytest.mark.parametrize(
    ("fixture_name", "expected_event", "expected_loop"),
    [
        ("before_shell.json", "pre_shell", False),
        ("after_file_edit.json", "post_edit", False),
        ("stop.json", "stop", False),
        ("stop_loop.json", "stop", True),
        ("session_start.json", "session_start", False),
    ],
)
def test_grok_build_fixtures_parse_all_events(fixture_name: str, expected_event: str, expected_loop: bool):
    payload = json.loads((GROK_FIXTURES / fixture_name).read_text(encoding="utf-8"))
    ev = parse_for_host("grok-build", payload, {"CURSOR_VERSION": "2.1.0"})
    assert ev.event == expected_event
    assert ev.loop_active is expected_loop
    assert ev.session_id == "grok-conv-1"
    assert ev.host_version == "2.1.0"


def test_user_email_and_transcript_path_never_forwarded(tmp_path: Path):
    raw = (GROK_FIXTURES / "before_shell.json").read_text(encoding="utf-8")
    ev = parse_for_host("grok-build", json.loads(raw), {})
    serialized = repr(ev)
    assert "alice@example.com" not in serialized
    assert "transcript.jsonl" not in serialized

    out, code, _ = execute_hook(
        "commit-guard",
        declared_host="grok-build",
        stdin_text=raw,
        env={"CURSOR_VERSION": "2.1.0"},
        dedup_dir=tmp_path / "dedup",
        delegate_fn=lambda _r, _e, _f: DelegateOutcome(passed=False, findings_count=1, summary="secret in auth.py"),
    )
    assert code == 0
    assert "alice@example.com" not in out
    assert "transcript.jsonl" not in out
    rendered = json.loads(out)
    assert rendered["permission"] == "deny"
    assert "secret in auth.py" in rendered["agent_message"]


def test_grok_build_stop_followup_and_session_start_rendering():
    stop_out, code = render_for_host(
        "grok-build",
        HookResult(decision="deny", event="stop", reason="Fix SQLi in app.py:12"),
    )
    assert code == 0
    assert json.loads(stop_out)["followup_message"].startswith("[secfoo]")

    start_out, code2 = render_for_host(
        "grok-build",
        HookResult(decision="warn", event="session_start", message="1 open High finding"),
    )
    assert code2 == 0
    assert json.loads(start_out) == {"additional_context": "1 open High finding"}


def test_grok_build_enable_disable_writes_version_1_and_loop_limit(tmp_path: Path):
    proj = tmp_path / "proj"
    user_recipes = tmp_path / "recipes"
    user_recipes.mkdir()
    (user_recipes / "turn-review.toml").write_text(
        'id = "turn-review"\nversion = 1\nevents = ["stop"]\nskills = ["sast"]\n',
        encoding="utf-8",
    )
    en1 = enable_recipe("commit-guard", host="grok-build", project_dir=proj)
    en2 = enable_recipe("turn-review", host="grok-build", project_dir=proj, user_recipes_dir=user_recipes)
    assert en1.changed is True and en2.changed is True
    cfg_path = proj / ".cursor" / "hooks.json"
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["version"] == 1
    assert "beforeShellExecution" in saved["hooks"]
    assert saved["hooks"]["stop"][0]["loop_limit"] == 2

    dis = disable_recipe("commit-guard", host="grok-build", project_dir=proj)
    assert dis.changed is True
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["hooks"]["beforeShellExecution"] == []

    plugin_hooks = json.loads((ROOT / "plugins" / "cursor-secfoo" / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    assert plugin_hooks["version"] == 1
    assert (ROOT / "docs" / "GROK_BUILD_AUTOMATIONS.md").is_file()


def test_grok_build_hook_is_reported_once_by_status_and_doctor(tmp_path: Path):
    from secfoo.automations.manager import doctor_automations, status_automations

    enable_recipe("commit-guard", host="grok-build", project_dir=tmp_path)
    rows = status_automations(tmp_path)
    assert len(rows) == 1
    (tmp_path / ".cursor" / "hooks.json").write_text("{not json", encoding="utf-8")
    assert len(doctor_automations(tmp_path, home_dir=tmp_path)) == 1


@pytest.mark.parametrize("loop_count", ["many", [1]])
def test_grok_build_malformed_loop_count_does_not_crash(loop_count):
    ev = parse_for_host("grok-build", {"hook_event_name": "stop", "loop_count": loop_count}, {})
    assert ev.event == "stop"
    assert ev.loop_active is True


@pytest.mark.parametrize("host", ["cursor", "grok-build"])
def test_user_scope_uses_the_home_directory_not_the_project(tmp_path: Path, host: str):
    from secfoo.automations.manager import status_automations

    home, proj = tmp_path / "home", tmp_path / "proj"
    user_config = home / ".cursor" / "hooks.json"

    enabled = enable_recipe("commit-guard", host=host, project_dir=proj, scope="user", home_dir=home)
    assert enabled.changed is True and user_config.is_file()
    assert not (proj / ".cursor").exists()
    assert [row["path"] for row in status_automations(proj, home_dir=home)] == [str(user_config)]

    disabled = disable_recipe("commit-guard", host=host, project_dir=proj, scope="user", home_dir=home)
    assert disabled.changed is True
    assert status_automations(proj, home_dir=home) == []
