"""Tests for standalone runtime sensor daemon (`secfoo sensor`) (#67)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess  # nosec B404 -- runs Python sample probe against local sensor
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from typer.testing import CliRunner

from secfoo.cli import app
from secfoo.runtime.client import SensorConfig
from secfoo.runtime.evidence import ingest_events
from secfoo.runtime.sensor_daemon import (
    DiskSpool,
    HitAggregator,
    SensorDaemon,
    SensorDaemonError,
    parse_listen_uri,
    render_service_manifest,
)
from secfoo.storage.repository import RunRepository

runner = CliRunner()


def _make_mock_server(db_path: Path, project_id: int) -> tuple[ThreadingHTTPServer, dict]:
    state: dict = {
        "online": True,
        "reject_next_events": False,
        "etag": '"v1"',
        "watchlist_symbols": ["secfoo.runtime.conformance.vulnerable.parse"],
        "event_batches": [],
        "heartbeats": [],
        "watchlist_requests": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if not state["online"]:
                self.send_response(503)
                self.end_headers()
                return
            parsed = urlparse(self.path)
            if parsed.path != "/api/runtime/v1/watchlist":
                self.send_response(404)
                self.end_headers()
                return
            state["watchlist_requests"] += 1
            if self.headers.get("If-None-Match") == state["etag"]:
                self.send_response(304)
                self.end_headers()
                return
            body = json.dumps(
                {
                    "version": 1,
                    "generated_at": "2026-12-05T00:00:00Z",
                    "entries": [
                        {
                            "finding_fingerprint": "fp-conformance",
                            "advisory": None,
                            "ecosystem": "PyPI",
                            "package": "conformance",
                            "version": "1.0",
                            "granularity": "symbol",
                            "symbols": state["watchlist_symbols"],
                            "source": "osv",
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("ETag", state["etag"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not state["online"]:
                self.send_response(503)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            parsed = urlparse(self.path)
            if parsed.path == "/api/runtime/v1/events":
                if state.get("reject_next_events"):
                    state["reject_next_events"] = False
                    self.send_response(400)
                    self.end_headers()
                    return
                lines = [ln for ln in raw.splitlines() if ln.strip()]
                state["event_batches"].append(lines)
                with RunRepository(db_path=db_path) as req_repo:
                    ingest_events(req_repo.connection, project_id, lines)
                resp = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            if parsed.path == "/api/runtime/v1/heartbeat":
                hb = json.loads(raw)
                qs = parse_qs(parsed.query)
                hb["_project"] = qs.get("project", [""])[0]
                state["heartbeats"].append(hb)
                resp = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


def test_refuses_missing_config_and_routable_listen(monkeypatch):
    for key in ("SECFOO_API_KEY", "SECFOO_API_KEY_FILE", "SECFOO_SERVER", "SECFOO_PROJECT"):
        monkeypatch.delenv(key, raising=False)
    res = runner.invoke(app, ["sensor", "run"])
    assert res.exit_code == 2
    assert "Error:" in res.output

    with pytest.raises(SensorDaemonError, match="routable"):
        parse_listen_uri("tcp://0.0.0.0:7461")
    with pytest.raises(SensorDaemonError, match="routable"):
        parse_listen_uri("tcp://192.168.1.5:7461")

    assert parse_listen_uri("tcp://127.0.0.1:7461").scheme == "tcp"
    assert parse_listen_uri("unix:///tmp/secfoo.sock").scheme == "unix"
    assert parse_listen_uri("npipe:////./pipe/secfoo-sensor").scheme == "npipe"


def test_hit_aggregation_and_disk_spool_eviction_and_drops(tmp_path: Path):
    agg = HitAggregator(max_pending=100)
    sid = "sess-1"
    for count in (1, 5, 42):
        agg.add_event(
            {
                "type": "hit",
                "session": sid,
                "finding_fingerprint": "fp-1",
                "symbol": "yaml.load",
                "route": "POST /upload",
                "auth": "anonymous",
                "count": count,
                "first_seen": "2026-12-05T00:00:01Z",
                "last_seen": "2026-12-05T00:00:02Z",
            }
        )
    lines = agg.drain_lines()
    assert len(lines) == 1
    assert json.loads(lines[0])["count"] == 42

    # Disk spool drops oldest batch when exceeding max_bytes
    spool = DiskSpool(tmp_path / "spool", max_bytes=220)
    b1 = [json.dumps({"seq": 1, "pad": "a" * 80})]
    b2 = [json.dumps({"seq": 2, "pad": "b" * 80})]
    b3 = [json.dumps({"seq": 3, "pad": "c" * 80})]
    spool.enqueue(b1)
    spool.enqueue(b2)
    spool.enqueue(b3)
    assert spool.dropped_batches >= 1
    assert spool.dropped_events >= 1
    remaining = spool.drain_oldest(limit=10)
    seqs = [json.loads(ln)["seq"] for _, batch in remaining for ln in batch]
    assert 1 not in seqs
    assert 3 in seqs


def test_daemon_multiple_probes_spool_drain_heartbeat_and_etag_watchlist(tmp_path: Path):
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/pay", "pay", "github")
        run_id = repo.get_run(
            repo.create_run(
                project_id=pid,
                skill_id="sca-reachability",
                skill_name="SCA",
                agent_id="claude",
                confluence_urls=[],
            )
        ).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="fp-conformance",
            run_id=run_id,
            current_ref="P1",
            package="conformance",
            severity="high",
        )
        srv, state = _make_mock_server(tmp_path / "db.sqlite", pid)
        try:
            port = srv.server_address[1]
            cfg = SensorConfig(
                api_key="sf_test_key",
                server=f"http://127.0.0.1:{port}",
                project="https://github.com/acme/pay",
                app="pay",
                env="prod",
            )
            watchlist_out = tmp_path / "wl.json"
            status_file = tmp_path / "status.json"
            daemon = SensorDaemon(
                config=cfg,
                listen_uris=["tcp://127.0.0.1:0"],
                watchlist_out=watchlist_out,
                spool_dir=tmp_path / "spool",
                status_file=status_file,
                flush_interval=0.2,
                heartbeat_interval=5.0,
                watchlist_poll_interval=5.0,
                max_spool_bytes=260,
            )

            async def exercise() -> None:
                await daemon.start_listeners()
                try:
                    # 1. Watchlist ETag poll -> 200 then 304, then update -> 200
                    assert await daemon.poll_watchlist_once() is True
                    assert await daemon.poll_watchlist_once() is False
                    state["etag"] = '"v2"'
                    state["watchlist_symbols"] = ["secfoo.runtime.conformance.vulnerable.parse", "pkg.extra"]
                    assert await daemon.poll_watchlist_once() is True
                    assert "pkg.extra" in watchlist_out.read_text(encoding="utf-8")

                    # 2. Two concurrent probes on the same TCP listener
                    listen_port = int(daemon.bound_addresses[0].rsplit(":", 1)[1])

                    def send_probe(idx: int) -> None:
                        sid = str(uuid.uuid4())
                        with socket.create_connection(("127.0.0.1", listen_port), timeout=3.0) as sock:
                            hello = json.dumps(
                                {
                                    "type": "hello",
                                    "protocol": 1,
                                    "runtime": "python",
                                    "runtime_version": "3.10.0",
                                    "probe_version": "0.1.0",
                                    "pid": 1000 + idx,
                                    "host": "localhost",
                                }
                            )
                            sock.sendall((hello + "\n").encode("utf-8"))
                            welcome = json.loads(sock.recv(4096).decode("utf-8").splitlines()[0])
                            assert welcome["type"] == "welcome"
                            sess = json.dumps(
                                {
                                    "type": "session",
                                    "id": sid,
                                    "language": "python",
                                    "source": "sensor",
                                    "started_at": "2026-12-05T00:00:00Z",
                                }
                            )
                            hit = json.dumps(
                                {
                                    "type": "hit",
                                    "session": sid,
                                    "finding_fingerprint": "fp-conformance",
                                    "symbol": "secfoo.runtime.conformance.vulnerable.parse",
                                    "route": "GET /items/{id}",
                                    "auth": "authenticated",
                                    "count": 3 + idx,
                                }
                            )
                            sock.sendall((sess + "\n" + hit + "\n").encode("utf-8"))

                    await asyncio.gather(
                        asyncio.to_thread(send_probe, 1),
                        asyncio.to_thread(send_probe, 2),
                    )
                    await asyncio.sleep(0.1)

                    # 3. Server goes down -> spools & drops oldest when full -> recovers & drains
                    state["online"] = False
                    assert await daemon.flush_once() is False
                    # Overflow small spool
                    daemon.spool.enqueue([json.dumps({"type": "bad", "pad": "x" * 180})])
                    daemon.spool.enqueue([json.dumps({"type": "bad", "pad": "y" * 180})])
                    assert daemon.spool.dropped_events > 0

                    state["online"] = True
                    await daemon.flush_once()
                    await daemon.heartbeat_once()
                    assert state["heartbeats"][-1]["dropped"] > 0

                    # 4. Run real Python sample app against live listener
                    sample_env = {
                        **os.environ,
                        "SECFOO_SENSOR": "1",
                        "SECFOO_SENSOR_ADDR": f"tcp://127.0.0.1:{listen_port}",
                        "SECFOO_WATCHLIST": str(watchlist_out),
                        "SECFOO_CONFORMANCE_STEP": "call",
                        "SECFOO_FLUSH_INTERVAL": "0.1",
                    }
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, "-m", "secfoo.sensor", "-m", "secfoo.runtime.conformance.sample_app"],
                        env=sample_env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    assert proc.returncode == 0, proc.stderr
                    await asyncio.sleep(0.15)
                    assert await daemon.flush_once() is True
                finally:
                    await daemon.stop()

            asyncio.run(exercise())

            rows = repo.connection.execute(
                "SELECT symbol, count FROM runtime_evidence WHERE finding_fingerprint = 'fp-conformance'"
            ).fetchall()
            assert rows
            assert status_file.is_file()
        finally:
            srv.shutdown()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipe listener test")
def test_windows_named_pipe_listener(tmp_path: Path):
    pipe_uri = f"npipe:////./pipe/secfoo-test-{uuid.uuid4().hex[:8]}"
    cfg = SensorConfig(
        api_key="k",
        server="http://127.0.0.1:9",
        project="https://github.com/acme/pay",
    )
    daemon = SensorDaemon(
        config=cfg,
        listen_uris=[pipe_uri],
        spool_dir=tmp_path / "spool",
        status_file=tmp_path / "status.json",
    )

    def _pipe_handshake(pipe_path: str) -> None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                with open(pipe_path, "r+b", buffering=0) as fh:
                    hello = json.dumps(
                        {
                            "type": "hello",
                            "protocol": 1,
                            "runtime": "python",
                            "runtime_version": "3.10.0",
                            "probe_version": "0.1.0",
                            "pid": 42,
                            "host": "localhost",
                        }
                    )
                    fh.write((hello + "\n").encode("utf-8"))
                    fh.flush()
                    line = fh.readline().decode("utf-8")
                    assert json.loads(line)["type"] == "welcome"
                    return
            except OSError:
                time.sleep(0.05)
        pytest.fail("timed out connecting to Windows named pipe")

    async def run_pipe() -> None:
        await daemon.start_listeners()
        try:
            await asyncio.to_thread(_pipe_handshake, daemon.specs[0].path)
        finally:
            await daemon.stop()

    asyncio.run(run_pipe())


def test_sensor_status_and_install_cli(tmp_path: Path):
    status_file = tmp_path / "status.json"
    status_file.write_text(
        json.dumps(
            {
                "running": True,
                "sensor_id": "secfoo-sensor-abc",
                "listeners": ["tcp://127.0.0.1:7461"],
                "active_clients": 2,
                "total_forwarded": 10,
                "spool_bytes": 0,
                "dropped_events": 0,
            }
        ),
        encoding="utf-8",
    )
    res_ok = runner.invoke(app, ["sensor", "status", "--status-file", str(status_file), "--json"])
    assert res_ok.exit_code == 0
    assert "secfoo-sensor-abc" in res_ok.output

    for target_os, expected_name in (
        ("linux", "secfoo-sensor.service"),
        ("darwin", "com.secfoo.sensor.plist"),
        ("win32", "install-secfoo-sensor.ps1"),
    ):
        fname, content = render_service_manifest(listen_uris=["tcp://127.0.0.1:7461"], target_os=target_os)
        assert fname == expected_name
        assert "7461" in content

    out_dir = tmp_path / "svc"
    res_install = runner.invoke(app, ["sensor", "install", "--output-dir", str(out_dir), "--os", "linux"])
    assert res_install.exit_code == 0
    assert (out_dir / "secfoo-sensor.service").is_file()


def test_permanent_400_unblocks_spool_and_tcp_auth_key_enforced(tmp_path: Path):
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("https://github.com/acme/pay", "pay", "github")
        run_id = repo.get_run(
            repo.create_run(
                project_id=pid,
                skill_id="sca-reachability",
                skill_name="SCA",
                agent_id="claude",
                confluence_urls=[],
            )
        ).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="fp-auth",
            run_id=run_id,
            current_ref="P1",
            package="conformance",
            severity="high",
        )
        srv, state = _make_mock_server(tmp_path / "db.sqlite", pid)
        try:
            port = srv.server_address[1]
            cfg = SensorConfig(
                api_key="sf_test_key",
                server=f"http://127.0.0.1:{port}",
                project="https://github.com/acme/pay",
            )
            daemon = SensorDaemon(
                config=cfg,
                listen_uris=["tcp://127.0.0.1:0"],
                spool_dir=tmp_path / "spool",
                status_file=tmp_path / "status.json",
                probe_key="shared-secret-key",
            )
            sid1 = str(uuid.uuid4())
            sid2 = str(uuid.uuid4())
            daemon.spool.enqueue(
                [
                    json.dumps(
                        {
                            "type": "session",
                            "id": sid1,
                            "language": "python",
                            "source": "sensor",
                            "started_at": "2026-12-05T00:00:00Z",
                        }
                    )
                ]
            )
            daemon.spool.enqueue(
                [
                    json.dumps(
                        {
                            "type": "session",
                            "id": sid2,
                            "language": "python",
                            "source": "sensor",
                            "started_at": "2026-12-05T00:00:01Z",
                        }
                    )
                ]
            )

            async def check() -> None:
                await daemon.start_listeners()
                try:
                    # 1. Batch 1 gets HTTP 400 -> dropped; batch 2 gets 200 and succeeds!
                    state["reject_next_events"] = True
                    assert await daemon.flush_once() is True
                    await daemon.heartbeat_once()
                    assert state["heartbeats"][-1]["dropped"] == 1
                    assert len(state["event_batches"]) == 1

                    # 2. TCP auth enforcement: unauthenticated session is ignored, authenticated accepted
                    listen_port = int(daemon.bound_addresses[0].rsplit(":", 1)[1])

                    def send_clients() -> None:
                        bad_sid = str(uuid.uuid4())
                        with socket.create_connection(("127.0.0.1", listen_port), timeout=2.0) as s:
                            s.sendall(
                                (
                                    json.dumps(
                                        {
                                            "type": "session",
                                            "id": bad_sid,
                                            "language": "python",
                                            "source": "sensor",
                                            "started_at": "2026-12-05T00:00:02Z",
                                        }
                                    )
                                    + "\n"
                                ).encode("utf-8")
                            )
                        good_sid = str(uuid.uuid4())
                        with socket.create_connection(("127.0.0.1", listen_port), timeout=2.0) as s:
                            s.sendall((json.dumps({"type": "auth", "key": "shared-secret-key"}) + "\n").encode("utf-8"))
                            s.sendall(
                                (
                                    json.dumps(
                                        {
                                            "type": "session",
                                            "id": good_sid,
                                            "language": "python",
                                            "source": "sensor",
                                            "started_at": "2026-12-05T00:00:03Z",
                                        }
                                    )
                                    + "\n"
                                ).encode("utf-8")
                            )

                    await asyncio.to_thread(send_clients)
                    await asyncio.sleep(0.1)
                    await daemon.flush_once()
                    assert len(state["event_batches"]) == 2
                finally:
                    await daemon.stop()

            asyncio.run(check())
        finally:
            srv.shutdown()
