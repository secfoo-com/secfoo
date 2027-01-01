"""Tests for the rerunnable real-app field-test harness (`field/`, #318)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from field.run import (
    REPO_ROOT,
    AdvisoryVerdict,
    Scorecard,
    _terminate_server,
    _wait_for_post_traffic_flush,
    diff_verdicts,
    discover_recipes,
    format_scorecard,
    run_recipe,
)
from field.run import (
    main as field_main,
)
from secfoo.runtime.conformance.kit import FakeSensor


class TestFieldHarnessDiscovery(unittest.TestCase):
    def test_discovers_builtin_python_and_node_recipes(self) -> None:
        recipes = discover_recipes()
        names = {p.name for p in recipes}
        self.assertIn("python-fastapi", names)
        self.assertIn("python-flask", names)
        self.assertIn("python-django", names)
        self.assertIn("node-http", names)

    def test_adding_new_directory_requires_no_runner_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "python-custom"
            app_dir.mkdir()
            (app_dir / "manifest.json").write_text('{"runtime":"python"}', encoding="utf-8")
            (app_dir / "expected.json").write_text('{"advisories":[]}', encoding="utf-8")
            # Incomplete dir should be ignored
            (root / "incomplete").mkdir()

            found = discover_recipes(root)
            self.assertEqual([p.name for p in found], ["python-custom"])


class TestFieldHarnessDiff(unittest.TestCase):
    def test_diff_verdicts_classifies_correct_fp_and_fn(self) -> None:
        expected = [
            {"advisory": "ADV-1", "package": "pkg", "symbol": "pkg.hit", "expected_state": "executed", "expected_route": "GET /hit", "why": "hit"},
            {"advisory": "ADV-2", "package": "pkg", "symbol": "pkg.fp", "expected_state": "not_observed", "why": "not hit"},
            {"advisory": "ADV-3", "package": "pkg", "symbol": "pkg.fn", "expected_state": "executed", "why": "missed"},
            {"advisory": "ADV-4", "package": "pkg", "symbol": "pkg.ok_unused", "expected_state": "not_observed", "why": "unused"},
        ]
        hit_counts = {"pkg.hit": 3, "pkg.fp": 1}
        routes = {"pkg.hit": {"GET /hit"}}
        correct, fps, fns = diff_verdicts(expected, hit_counts, routes, {"pkg"})

        self.assertEqual([v.advisory_id for v in correct], ["ADV-1", "ADV-4"])
        self.assertEqual([v.advisory_id for v in fps], ["ADV-2"])
        self.assertEqual([v.advisory_id for v in fns], ["ADV-3"])

    def test_scorecard_fails_with_readable_diff_on_regression(self) -> None:
        card = Scorecard(
            app="demo",
            runtime="python",
            recipe_dir="field/demo",
            tests_passed=True,
            tests_duration_s=0.1,
            protocol_errors=[],
            false_negatives=[
                AdvisoryVerdict(
                    advisory_id="ADV-MISS",
                    symbol="pkg.missed",
                    expected_state="executed",
                    observed_state="not_observed",
                    hit_count=0,
                    observed_routes=[],
                    expected_route=None,
                    status="false_negative",
                )
            ],
        )
        self.assertFalse(card.passed)
        text = format_scorecard(card)
        self.assertIn("FAIL", text)
        self.assertIn("ADV-MISS", text)
        self.assertIn("pkg.missed", text)


class TestFieldHarnessWorkflow(unittest.TestCase):
    def test_weekly_workflow_exists_and_is_not_pr_check(self) -> None:
        wf = REPO_ROOT / ".github" / "workflows" / "field-tests.yml"
        self.assertTrue(wf.is_file())
        content = wf.read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", content)
        self.assertIn("schedule:", content)
        self.assertNotIn("pull_request:", content)
        self.assertIn("python -m field.run", content)
        self.assertIn("GITHUB_STEP_SUMMARY", content)
        self.assertIn("upload-artifact", content)

    def test_workflow_is_read_only_and_pins_actions_to_a_commit(self) -> None:
        import re

        content = (REPO_ROOT / ".github" / "workflows" / "field-tests.yml").read_text(encoding="utf-8")
        self.assertRegex(content, r"(?m)^permissions:\n  contents: read$")
        uses = re.findall(r"uses:\s*(\S+)", content)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$", f"{ref} is not pinned to a commit SHA")
        # Matrix values reach the shell through env, not expression interpolation.
        self.assertNotIn('field.run "' + "$" + "{{", content)

    def test_docs_exist(self) -> None:
        doc = REPO_ROOT / "docs" / "field-tests" / "README.md"
        self.assertTrue(doc.is_file())
        self.assertIn("python -m field.run", doc.read_text(encoding="utf-8"))


class TestFieldHarnessEndToEnd(unittest.TestCase):
    def test_python_fastapi_recipe_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "scorecard.json"
            md_out = Path(tmp) / "summary.md"
            rc = field_main([
                str(REPO_ROOT / "field" / "python-fastapi"),
                "--json-out",
                str(json_out),
                "--markdown-out",
                str(md_out),
            ])
            self.assertEqual(rc, 0)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 1)
            self.assertEqual(len(data[0]["correct"]), 2)
            self.assertEqual(data[0]["false_positives"], [])
            self.assertEqual(data[0]["false_negatives"], [])
            self.assertTrue(md_out.is_file())

    def test_node_http_recipe_end_to_end(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        card = run_recipe(REPO_ROOT / "field" / "node-http")
        self.assertTrue(card.passed, format_scorecard(card))
        self.assertEqual(len(card.correct), 2)
        self.assertEqual(card.false_positives, [])
        self.assertEqual(card.false_negatives, [])

    def test_python_flask_recipe_end_to_end(self) -> None:
        if importlib.util.find_spec("flask") is None or importlib.util.find_spec("flask_login") is None:
            self.skipTest("flask/flask_login not installed")
        card = run_recipe(REPO_ROOT / "field" / "python-flask")
        self.assertTrue(card.passed, format_scorecard(card))
        self.assertEqual(len(card.correct), 2)
        self.assertEqual(card.false_positives, [])
        self.assertEqual(card.false_negatives, [])

    def test_python_django_recipe_end_to_end(self) -> None:
        if importlib.util.find_spec("django") is None:
            self.skipTest("django not installed")
        card = run_recipe(REPO_ROOT / "field" / "python-django")
        self.assertTrue(card.passed, format_scorecard(card))
        self.assertEqual(len(card.correct), 2)
        self.assertEqual(card.false_positives, [])
        self.assertEqual(card.false_negatives, [])

    def test_cli_list_returns_json_array(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([str(REPO_ROOT / "src"), str(REPO_ROOT)])
        proc = subprocess.run(
            [sys.executable, "-m", "field.run", "--list"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dirs = json.loads(proc.stdout)
        self.assertIn("field/python-fastapi", dirs)
        self.assertIn("field/node-http", dirs)


class TestFieldHarnessWindowsFlushAndShutdown(unittest.TestCase):
    def test_wait_for_post_traffic_flush_ignores_stale_sessions_and_accepts_python_or_node(self) -> None:
        t0 = datetime(2026, 12, 17, 12, 0, 1, tzinfo=timezone.utc)
        sensor = mock.Mock()
        sensor.lines = [
            "not-json",
            json.dumps({"type": "session", "id": "s1", "ended_at": "2026-12-17T12:00:00.500000+00:00"}),
        ]
        self.assertFalse(_wait_for_post_traffic_flush(sensor, t0, timeout_s=0.04, poll_s=0.01))

        # Python session with ended_at >= t0 arrives after a brief delay.
        def append_later() -> None:
            sensor.lines.append(
                json.dumps({"type": "session", "id": "s1", "ended_at": "2026-12-17T12:00:01.050000+00:00"}),
            )

        timer = threading.Timer(0.02, append_later)
        timer.start()
        try:
            self.assertTrue(_wait_for_post_traffic_flush(sensor, t0, timeout_s=1.0, poll_s=0.01))
        finally:
            timer.join(timeout=1.0)

        # Node session with Z-suffixed last_seen >= t0.
        node_sensor = mock.Mock()
        node_sensor.lines = [
            json.dumps({"type": "session", "id": "n1", "last_seen": "2026-12-17T12:00:02.000Z"}),
        ]
        self.assertTrue(_wait_for_post_traffic_flush(node_sensor, t0, timeout_s=0.2, poll_s=0.01))

    def test_terminate_server_windows_prefers_ctrl_break_then_falls_back(self) -> None:
        proc = mock.Mock()
        proc.stdout = mock.Mock()
        proc.stderr = mock.Mock()
        with mock.patch("field.run.os.name", "nt"), mock.patch("field.run.signal.CTRL_BREAK_EVENT", 21, create=True):
            _terminate_server(proc)
        proc.send_signal.assert_called_once_with(21)
        proc.wait.assert_called_once_with(timeout=3)
        proc.terminate.assert_not_called()
        proc.stdout.close.assert_called_once()
        proc.stderr.close.assert_called_once()

        # Fallback when CTRL_BREAK_EVENT raises OSError and terminate times out.
        proc2 = mock.Mock()
        proc2.stdout = None
        proc2.stderr = None
        proc2.send_signal.side_effect = OSError("no console")
        proc2.wait.side_effect = [subprocess.TimeoutExpired("cmd", 5), None]
        with mock.patch("field.run.os.name", "nt"), mock.patch("field.run.signal.CTRL_BREAK_EVENT", 21, create=True):
            _terminate_server(proc2)
        proc2.terminate.assert_called_once()
        proc2.kill.assert_called_once()

        # POSIX path skips CTRL_BREAK_EVENT and terminates cleanly.
        proc3 = mock.Mock()
        proc3.stdout = None
        proc3.stderr = None
        with mock.patch("field.run.os.name", "posix"):
            _terminate_server(proc3)
        proc3.send_signal.assert_not_called()
        proc3.terminate.assert_called_once()
        proc3.wait.assert_called_once_with(timeout=5)

    def test_fake_sensor_drain_joins_reader_threads(self) -> None:
        sensor = FakeSensor()
        finished = threading.Event()

        def slow_reader() -> None:
            threading.Event().wait(0.03)
            finished.set()

        t = threading.Thread(target=slow_reader, daemon=True)
        t.start()
        sensor._readers.append(t)
        try:
            sensor.drain(timeout=1.0)
            self.assertTrue(finished.is_set())
        finally:
            sensor.close()


if __name__ == "__main__":
    unittest.main()
