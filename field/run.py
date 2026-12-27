"""`python -m field.run <dir>`: rerunnable real-app field-test runner (#318).

Discovers app recipes under `field/<runtime>-<app>/` with zero hardcoded
app names, runs the app's test suite and live traffic under the Secfoo
runtime probe, ingests emitted events, diffs verdicts against
`expected.json`, and prints a scorecard with latency overhead.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess  # nosec B404 -- runs recipe-defined test/serve/traffic commands
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from dataclasses import field as dc_field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from secfoo.runtime.conformance.kit import FakeSensor
from secfoo.runtime.protocol import ProtocolError, validate_message

REPO_ROOT = Path(__file__).resolve().parent.parent
FIELD_ROOT = Path(__file__).resolve().parent
NODE_PROBE_ENTRY = REPO_ROOT / "npm" / "secfoo-sensor" / "index.js"


@dataclass
class AdvisoryVerdict:
    advisory_id: str
    symbol: str
    expected_state: str
    observed_state: str
    hit_count: int
    observed_routes: list[str]
    expected_route: str | None
    status: str  # "correct" | "false_positive" | "false_negative"
    why: str = ""


@dataclass
class OverheadStats:
    samples: int
    baseline_p50_ms: float
    baseline_p99_ms: float
    probed_p50_ms: float
    probed_p99_ms: float
    delta_p50_ms: float
    delta_p99_ms: float


@dataclass
class Scorecard:
    app: str
    runtime: str
    recipe_dir: str
    tests_passed: bool
    tests_duration_s: float
    protocol_errors: list[str]
    correct: list[AdvisoryVerdict] = dc_field(default_factory=list)
    false_positives: list[AdvisoryVerdict] = dc_field(default_factory=list)
    false_negatives: list[AdvisoryVerdict] = dc_field(default_factory=list)
    overhead: OverheadStats | None = None
    error: str = ""

    @property
    def passed(self) -> bool:
        return (
            not self.error
            and self.tests_passed
            and not self.protocol_errors
            and not self.false_positives
            and not self.false_negatives
        )


def discover_recipes(root: Path = FIELD_ROOT) -> list[Path]:
    """Return sorted recipe directories containing manifest.json & expected.json."""
    if not root.is_dir():
        return []
    recipes: list[Path] = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / "manifest.json").is_file() and (child / "expected.json").is_file():
            recipes.append(child)
    return recipes


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 3)


def _expand_tokens(parts: list[str], *, port: int | None = None, recipe_dir: Path | None = None) -> list[str]:
    out: list[str] = []
    for part in parts:
        val = part.replace("{python}", sys.executable)
        if port is not None:
            val = val.replace("{port}", str(port))
        if recipe_dir is not None:
            val = val.replace("{dir}", str(recipe_dir))
        out.append(val)
    return out


_PYTHON_SITECUSTOMIZE = """\
try:
    import secfoo.sensor as _secfoo_sensor
    _secfoo_sensor.start_from_env()
except Exception:
    pass
"""


def _probe_env(
    *,
    runtime: str,
    recipe_dir: Path,
    watchlist_path: Path,
    enabled: bool,
    sensor_addr: str = "",
    hook_dir: Path | None = None,
) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SECFOO_")}
    src_path = str(REPO_ROOT / "src")
    existing_py = env.get("PYTHONPATH", "")
    hook_parts = [str(hook_dir)] if (enabled and runtime == "python" and hook_dir is not None) else []
    py_parts = [*hook_parts, str(recipe_dir), src_path] + ([existing_py] if existing_py else [])
    env["PYTHONPATH"] = os.pathsep.join(py_parts)
    env["SECFOO_WATCHLIST"] = str(watchlist_path)
    env["SECFOO_FLUSH_INTERVAL"] = "0.1"
    env["SECFOO_APP_ROOT"] = str(recipe_dir)
    vendor_dir = recipe_dir / "vendor"
    if runtime == "node" and vendor_dir.is_dir():
        existing_node_path = env.get("NODE_PATH", "")
        env["NODE_PATH"] = os.pathsep.join([str(vendor_dir)] + ([existing_node_path] if existing_node_path else []))
    if enabled:
        env["SECFOO_SENSOR"] = "1"
        env["SECFOO_SENSOR_ADDR"] = sensor_addr
        if runtime == "node":
            existing_node_opts = env.get("NODE_OPTIONS", "").strip()
            req = f"--require {NODE_PROBE_ENTRY}"
            env["NODE_OPTIONS"] = f"{existing_node_opts} {req}".strip()
    else:
        env["SECFOO_SENSOR"] = "0"
    return env


def _wait_ready(url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:  # nosec B310 -- loopback health URL
                if 200 <= resp.status < 500:
                    return
        except (urllib.error.URLError, OSError) as exc:
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"Server did not become ready at {url}: {last_err}")


def _run_traffic(
    traffic_cmd: list[str],
    *,
    recipe_dir: Path,
    port: int,
) -> list[float]:
    cmd = _expand_tokens(traffic_cmd, port=port, recipe_dir=recipe_dir)
    proc = subprocess.run(  # nosec B603 -- recipe-defined traffic command
        cmd,
        cwd=str(recipe_dir),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Traffic script failed ({proc.returncode}): {proc.stderr or proc.stdout}")
    latencies: list[float] = []
    for line in reversed(proc.stdout.strip().splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
            if isinstance(payload, dict) and isinstance(payload.get("latencies_ms"), list):
                latencies = [float(x) for x in payload["latencies_ms"]]
                break
        except json.JSONDecodeError:
            continue
    return latencies


def _parse_events(lines: list[str]) -> tuple[dict[str, int], dict[str, set[str]], set[str], list[str]]:
    """Return (hit_counts_by_symbol, routes_by_symbol, loaded_packages, protocol_errors)."""
    latest_counts: dict[tuple[str, str, str], int] = {}
    routes_by_symbol: dict[str, set[str]] = {}
    loaded_packages: set[str] = set()
    errors: list[str] = []
    for idx, raw in enumerate(lines, start=1):
        try:
            msg = validate_message(json.loads(raw))
        except (json.JSONDecodeError, ProtocolError) as exc:
            errors.append(f"line {idx}: {exc}")
            continue
        mtype = msg.get("type")
        if mtype == "load":
            pkg = msg.get("package")
            if pkg:
                loaded_packages.add(str(pkg))
        elif mtype == "hit":
            sym = str(msg.get("symbol", ""))
            sess = str(msg.get("session", ""))
            route = str(msg.get("route", ""))
            latest_counts[(sess, sym, route)] = int(msg.get("count", 0))
            if route:
                routes_by_symbol.setdefault(sym, set()).add(route)
    hit_counts: dict[str, int] = {}
    for (_sess, sym, _route), cnt in latest_counts.items():
        hit_counts[sym] = hit_counts.get(sym, 0) + cnt
    return hit_counts, routes_by_symbol, loaded_packages, errors


def diff_verdicts(
    expected_entries: list[dict[str, Any]],
    hit_counts: dict[str, int],
    routes_by_symbol: dict[str, set[str]],
    loaded_packages: set[str],
) -> tuple[list[AdvisoryVerdict], list[AdvisoryVerdict], list[AdvisoryVerdict]]:
    """Compare observed runtime evidence against expected.json entries."""
    correct: list[AdvisoryVerdict] = []
    false_positives: list[AdvisoryVerdict] = []
    false_negatives: list[AdvisoryVerdict] = []

    for entry in expected_entries:
        advisory_id = str(entry["advisory"])
        symbol = str(entry["symbol"])
        package = str(entry.get("package", ""))
        expected_state = str(entry["expected_state"])
        expected_route = entry.get("expected_route")
        why = str(entry.get("why", ""))

        count = hit_counts.get(symbol, 0)
        routes = sorted(routes_by_symbol.get(symbol, set()))
        if count > 0:
            observed_state = "executed"
        elif package and package in loaded_packages:
            observed_state = "loaded"
        else:
            observed_state = "not_observed"

        if expected_state == "executed":
            route_ok = True if not expected_route else (expected_route in routes)
            if observed_state == "executed" and route_ok:
                status = "correct"
                correct.append(AdvisoryVerdict(advisory_id, symbol, expected_state, observed_state, count, routes, expected_route, status, why))
            else:
                status = "false_negative"
                false_negatives.append(AdvisoryVerdict(advisory_id, symbol, expected_state, observed_state, count, routes, expected_route, status, why))
        elif expected_state in ("not_observed", "not_loaded", "loaded"):
            if observed_state == "executed":
                status = "false_positive"
                false_positives.append(AdvisoryVerdict(advisory_id, symbol, expected_state, observed_state, count, routes, expected_route, status, why))
            else:
                status = "correct"
                correct.append(AdvisoryVerdict(advisory_id, symbol, expected_state, observed_state, count, routes, expected_route, status, why))
        else:
            status = "false_negative"
            false_negatives.append(AdvisoryVerdict(advisory_id, symbol, expected_state, observed_state, count, routes, expected_route, status, why))

    return correct, false_positives, false_negatives


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _has_post_traffic_session(lines: list[str], after: datetime) -> bool:
    for raw in lines:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict) or msg.get("type") != "session":
            continue
        ts = _parse_iso_utc(msg.get("ended_at") or msg.get("last_seen"))
        if ts is not None and ts >= after:
            return True
    return False


def _wait_for_post_traffic_flush(
    sensor: FakeSensor,
    traffic_done_at: datetime,
    *,
    timeout_s: float = 5.0,
    poll_s: float = 0.05,
) -> bool:
    """Wait until FakeSensor receives a session event written at or after `traffic_done_at`."""
    deadline = time.monotonic() + max(0.0, timeout_s)
    while True:
        if _has_post_traffic_session(list(sensor.lines), traffic_done_at):
            # Allow trailing hit lines from the same batch to finish appending.
            time.sleep(0.15)
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll_s)


def _terminate_server(proc: subprocess.Popen[str]) -> None:
    """Shut down the test server, allowing clean atexit flushes on Windows when possible."""
    try:
        if os.name == "nt":
            try:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                proc.wait(timeout=3)
                return
            except (OSError, subprocess.TimeoutExpired):
                # Group may have already exited or ignored Ctrl+Break; fall through to terminate().
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


def _run_server_and_traffic(
    *,
    serve_cmd: list[str],
    traffic_cmd: list[str],
    health_path: str,
    recipe_dir: Path,
    env: dict[str, str],
    sensor: FakeSensor | None = None,
) -> list[float]:
    port = _free_port()
    cmd = _expand_tokens(serve_cmd, port=port, recipe_dir=recipe_dir)
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(  # nosec B603 -- recipe-defined server command
        cmd,
        cwd=str(recipe_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **popen_kwargs,
    )
    try:
        _wait_ready(f"http://127.0.0.1:{port}{health_path}")
        latencies = _run_traffic(traffic_cmd, recipe_dir=recipe_dir, port=port)
        if sensor is not None:
            traffic_done_at = datetime.now(timezone.utc)
            _wait_for_post_traffic_flush(sensor, traffic_done_at)
        else:
            time.sleep(0.1)
        return latencies
    finally:
        _terminate_server(proc)


def run_recipe(recipe_dir: Path) -> Scorecard:
    """Execute one field-test recipe directory and return its Scorecard."""
    recipe_dir = recipe_dir.resolve()
    manifest = json.loads((recipe_dir / "manifest.json").read_text(encoding="utf-8"))
    expected = json.loads((recipe_dir / "expected.json").read_text(encoding="utf-8"))
    watchlist_path = recipe_dir / manifest.get("watchlist", "watchlist.json")
    app_name = str(manifest.get("name", recipe_dir.name))
    runtime = str(manifest["runtime"])

    sensor = FakeSensor()
    tests_passed = False
    tests_duration_s = 0.0
    overhead: OverheadStats | None = None
    error_msg = ""
    hook_tmp: tempfile.TemporaryDirectory[str] | None = None

    try:
        hook_dir: Path | None = None
        if runtime == "python":
            hook_tmp = tempfile.TemporaryDirectory(prefix="secfoo-field-hook-")
            hook_dir = Path(hook_tmp.name)
            (hook_dir / "sitecustomize.py").write_text(_PYTHON_SITECUSTOMIZE, encoding="utf-8")

        # 1. Run the app's own test suite under the probe.
        test_env = _probe_env(
            runtime=runtime,
            recipe_dir=recipe_dir,
            watchlist_path=watchlist_path,
            enabled=True,
            sensor_addr=sensor.address,
            hook_dir=hook_dir,
        )
        test_cmd = _expand_tokens(list(manifest["test_command"]), recipe_dir=recipe_dir)
        t0 = time.perf_counter()
        test_proc = subprocess.run(  # nosec B603 -- recipe-defined test command
            test_cmd,
            cwd=str(recipe_dir),
            env=test_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        tests_duration_s = round(time.perf_counter() - t0, 3)
        tests_passed = test_proc.returncode == 0
        if not tests_passed:
            error_msg = f"test_command exited {test_proc.returncode}: {(test_proc.stderr or test_proc.stdout).strip()[:400]}"

        # 2. Baseline traffic (probe off).
        base_env = _probe_env(
            runtime=runtime,
            recipe_dir=recipe_dir,
            watchlist_path=watchlist_path,
            enabled=False,
        )
        base_latencies = _run_server_and_traffic(
            serve_cmd=list(manifest["serve_command"]),
            traffic_cmd=list(manifest["traffic_command"]),
            health_path=str(manifest.get("health_path", "/health")),
            recipe_dir=recipe_dir,
            env=base_env,
        )

        # 3. Probed traffic (probe on).
        probed_env = _probe_env(
            runtime=runtime,
            recipe_dir=recipe_dir,
            watchlist_path=watchlist_path,
            enabled=True,
            sensor_addr=sensor.address,
            hook_dir=hook_dir,
        )
        probed_latencies = _run_server_and_traffic(
            serve_cmd=list(manifest["serve_command"]),
            traffic_cmd=list(manifest["traffic_command"]),
            health_path=str(manifest.get("health_path", "/health")),
            recipe_dir=recipe_dir,
            env=probed_env,
            sensor=sensor,
        )

        b_p50 = _percentile(base_latencies, 50)
        b_p99 = _percentile(base_latencies, 99)
        p_p50 = _percentile(probed_latencies, 50)
        p_p99 = _percentile(probed_latencies, 99)
        overhead = OverheadStats(
            samples=min(len(base_latencies), len(probed_latencies)),
            baseline_p50_ms=b_p50,
            baseline_p99_ms=b_p99,
            probed_p50_ms=p_p50,
            probed_p99_ms=p_p99,
            delta_p50_ms=round(p_p50 - b_p50, 3),
            delta_p99_ms=round(p_p99 - b_p99, 3),
        )
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as exc:  # pragma: no cover - surfaced in scorecard
        error_msg = str(exc)
    finally:
        sensor.drain()
        sensor.close()
        if hook_tmp is not None:
            hook_tmp.cleanup()

    hit_counts, routes_by_symbol, loaded_packages, proto_errors = _parse_events(sensor.lines)
    correct, fps, fns = diff_verdicts(
        list(expected.get("advisories", [])),
        hit_counts,
        routes_by_symbol,
        loaded_packages,
    )
    return Scorecard(
        app=app_name,
        runtime=runtime,
        recipe_dir=str(recipe_dir),
        tests_passed=tests_passed,
        tests_duration_s=tests_duration_s,
        protocol_errors=proto_errors,
        correct=correct,
        false_positives=fps,
        false_negatives=fns,
        overhead=overhead,
        error=error_msg,
    )


def format_scorecard(card: Scorecard) -> str:
    lines = [
        f"=== Field Test Scorecard: {card.app} ({card.runtime}) ===",
        f"Status: {'PASS' if card.passed else 'FAIL'} | Tests: {'PASS' if card.tests_passed else 'FAIL'} ({card.tests_duration_s}s)",
        f"Verdicts: {len(card.correct)} correct, {len(card.false_positives)} wrong 'executed' (FP), {len(card.false_negatives)} wrong 'not observed' (FN)",
    ]
    if card.overhead:
        oh = card.overhead
        lines.append(
            f"Overhead ({oh.samples} reqs): p50 {oh.baseline_p50_ms}ms -> {oh.probed_p50_ms}ms (delta {oh.delta_p50_ms:+.3f}ms) | "
            f"p99 {oh.baseline_p99_ms}ms -> {oh.probed_p99_ms}ms (delta {oh.delta_p99_ms:+.3f}ms)"
        )
    if card.false_positives:
        lines.append("False Positives (wrong 'executed'):")
        for v in card.false_positives:
            lines.append(f"  - {v.advisory_id} ({v.symbol}): expected={v.expected_state}, observed={v.observed_state}, hits={v.hit_count}")
    if card.false_negatives:
        lines.append("False Negatives (wrong 'not observed' / route mismatch):")
        for v in card.false_negatives:
            lines.append(
                f"  - {v.advisory_id} ({v.symbol}): expected={v.expected_state} route={v.expected_route}, "
                f"observed={v.observed_state} routes={v.observed_routes}"
            )
    if card.protocol_errors:
        lines.append(f"Protocol errors ({len(card.protocol_errors)}): {card.protocol_errors[:3]}")
    if card.error:
        lines.append(f"Error: {card.error}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m field.run", description="Run Secfoo real-app field tests")
    parser.add_argument("recipe", nargs="?", help="Path to a field/<runtime>-<app> recipe directory")
    parser.add_argument("--all", action="store_true", help="Run every discovered recipe under field/")
    parser.add_argument("--list", action="store_true", help="Print discovered recipe paths as JSON and exit")
    parser.add_argument("--json-out", help="Write scorecard JSON to this path")
    parser.add_argument("--markdown-out", help="Write markdown scorecard summary to this path")
    args = parser.parse_args(argv)

    if args.list:
        dirs = [str(p.relative_to(REPO_ROOT)).replace("\\", "/") for p in discover_recipes()]
        print(json.dumps(dirs))
        return 0

    targets = discover_recipes() if args.all else ([Path(args.recipe)] if args.recipe else [])
    if not targets:
        parser.error("Provide a recipe directory or --all / --list")

    cards = [run_recipe(t) for t in targets]
    for card in cards:
        print(format_scorecard(card))

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([asdict(c) for c in cards], indent=2),
            encoding="utf-8",
        )
    if args.markdown_out:
        md = "\n\n".join(f"```text\n{format_scorecard(c)}\n```" for c in cards)
        Path(args.markdown_out).write_text(md + "\n", encoding="utf-8")

    return 0 if all(c.passed for c in cards) else 1


if __name__ == "__main__":
    raise SystemExit(main())
