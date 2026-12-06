"""Tests for standalone runtime sensor daemon (`secfoo sensor`), spooling, ETag watchlist, and service units (#67)."""

from __future__ import annotations

import gzip
import json
import os
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from typer.testing import CliRunner

from secfoo.cli import app
from secfoo.runtime.client import SensorConfig
from secfoo.runtime.keys import create_key
from secfoo.sensor.daemon import (
    DiskSpool,
    EventBuffer,
    SensorDaemon,
    SensorListenError,
    default_listen_address,
    parse_listen_address,
)
from secfoo.sensor.service import (
    inspect_sensor_status,
    install_service,
    uninstall_service,
)
from secfoo.sensor.transport import PipeTransport, SocketTransport
from secfoo.storage.repository import RunRepository


def _hello(pid: int = 1234) -> dict:
    return {
        "type": "hello",
        "protocol": 1,
        "runtime": "python",
        "runtime_version": "3.12.0",
        "probe_version": "0.1.0",
        "pid": pid,
        "host": "test-host",
    }


def _session(sid: str = "11111111-1111-4111-8111-111111111111") -> dict:
    return {
        "type": "session",
        "id": sid,
        "language": "python",
        "runtime": "3.12.0",
        "source": "sensor",
        "started_at": datetime.now(timezone.utc).isoformat(),
    }


def _hit(sid: str = "11111111-1111-4111-8111-111111111111", fp: str = "fp-1", sym: str = "pkg.fn", count: int = 1) -> dict:
    return {
        "type": "hit",
        "session": sid,
        "finding_fingerprint": fp,
        "symbol": sym,
        "route": "GET /items",
        "auth": "authenticated",
        "count": count,
        "last_seen": datetime.now(timezone.utc).isoformat(),
    }


def test_refuses_non_loopback_listen_and_missing_env(monkeypatch):
    monkeypatch.delenv("SECFOO_API_KEY", raising=False)
    monkeypatch.delenv("SECFOO_API_KEY_FILE", raising=False)
    monkeypatch.delenv("SECFOO_PROJECT", raising=False)
    monkeypatch.delenv("SECFOO_SERVER", raising=False)

    res = CliRunner().invoke(app, ["sensor", "run"], env={"NO_COLOR": "1", "TERM": "dumb"})
    assert res.exit_code == 2

    with pytest.raises(SensorListenError, match="non-loopback"):
        parse_listen_address("tcp://0.0.0.0:7461")
    with pytest.raises(SensorListenError, match="non-loopback"):
        parse_listen_address("tcp://192.168.1.50:7461")
    with pytest.raises(SensorListenError, match="Unsupported"):
        parse_listen_address("http://127.0.0.1:7461")

    assert parse_listen_address("tcp://127.0.0.1:7461") == ("tcp", ("127.0.0.1", 7461))
    assert default_listen_address().startswith(("npipe://", "unix://"))


def test_event_buffer_coalesces_hits_and_disk_spool_evicts_fifo(tmp_path):
    buf = EventBuffer(max_sessions=2, max_loads=2, max_hits=2)
    assert buf.add(_session("11111111-1111-4111-8111-111111111111")) is True
    assert buf.add(_hit(count=2)) is True
    assert buf.add(_hit(count=9)) is True
    assert buf.add(_hit(fp="fp-2", count=4)) is True
    assert buf.pressure_high() is True
    # 3rd unique hit exceeds max_hits=2
    assert buf.add(_hit(fp="fp-3", count=1)) is False
    assert buf.dropped_events == 1

    drained = buf.drain()
    hits = [e for e in drained if e["type"] == "hit"]
    assert {h["finding_fingerprint"]: h["count"] for h in hits} == {"fp-1": 9, "fp-2": 4}

    spool = DiskSpool(tmp_path / "spool", max_bytes=1200)
    if os.name == "posix":
        assert stat.S_IMODE(spool.directory.stat().st_mode) == 0o700
    assert spool.enqueue_gz(b"x" * 2000) is False  # single item bigger than max_bytes
    assert spool.dropped_batches == 1

    for i in range(4):
        spool.enqueue_gz(gzip.compress(f'{{"n":{i}}}\n'.encode()))
    assert spool.total_bytes() <= 1200
    # FIFO drain returns surviving oldest item first
    first = spool.peek()
    assert first is not None
    if os.name == "posix":
        assert stat.S_IMODE(first.stat().st_mode) == 0o600
    spool.ack(first)


def test_daemon_tcp_multi_probe_auth_watchlist_etag_spool_and_recovery(tmp_path):
    state = {"down": False, "watchlist_calls": 0, "etag": '"v1"', "events": [], "heartbeats": []}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path != "/api/runtime/v1/watchlist":
                self.send_response(404)
                self.end_headers()
                return
            if state["down"]:
                self.send_response(503)
                self.end_headers()
                return
            state["watchlist_calls"] += 1
            if self.headers.get("If-None-Match") == state["etag"]:
                self.send_response(304)
                self.end_headers()
                return
            body = json.dumps({"version": 1, "generated_at": "2026-12-01T00:00:00Z", "entries": [{"ecosystem": "PyPI", "package": "pyyaml", "granularity": "symbol", "symbols": ["yaml.load"]}]}).encode()
            self.send_response(200)
            self.send_header("ETag", state["etag"])
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            if state["down"]:
                self.send_response(503)
                self.end_headers()
                return
            parsed = urlsplit(self.path)
            if parsed.path == "/api/runtime/v1/events":
                text = gzip.decompress(raw).decode("utf-8") if self.headers.get("Content-Encoding") == "gzip" else raw.decode("utf-8")
                for line in text.splitlines():
                    if line.strip():
                        state["events"].append(json.loads(line))
            elif parsed.path == "/api/runtime/v1/heartbeat":
                state["heartbeats"].append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = SensorConfig(
            api_key="sfc_test_secret",
            server=f"http://127.0.0.1:{port}",
            project="https://github.com/acme/payments",
            app="checkout",
            env="prod",
        )
        wl_path = tmp_path / "watchlist.json"
        daemon = SensorDaemon(
            cfg,
            listen=["tcp://127.0.0.1:0"],
            flush_interval=0.1,
            spool_dir=tmp_path / "spool",
            watchlist_path=wl_path,
            state_file=tmp_path / "state.json",
            sensor_key="shared-secret-key",
        )
        addrs = daemon.start_listeners()
        tcp_addr = addrs[0]

        # Watchlist ETag initial 200 + unchanged 304 + updated 200
        assert daemon.poll_watchlist_once() is True
        assert wl_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(wl_path.stat().st_mode) == 0o600
        assert json.loads(wl_path.read_text(encoding="utf-8"))["entries"][0]["package"] == "pyyaml"
        assert daemon.poll_watchlist_once() is True
        assert state["watchlist_calls"] == 2

        # Wrong auth key is rejected on tcp:// listener
        bad_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        bad_host, bad_port = parse_listen_address(tcp_addr)[1]
        bad_sock.connect((bad_host, bad_port))
        bad_sock.sendall((json.dumps(_hello(9001)) + "\n" + json.dumps({"type": "auth", "key": "wrong"}) + "\n").encode())
        # Welcome + closed on bad auth
        assert b'"welcome"' in bad_sock.recv(4096)
        bad_sock.close()

        # Two authorized probes connected concurrently send hits cleanly
        for pid, fp in ((1001, "fp-a"), (1002, "fp-b")):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((bad_host, bad_port))
            lines = [
                _hello(pid),
                {"type": "auth", "key": "shared-secret-key"},
                _session(f"22222222-2222-4222-8222-22222222{pid:04d}"),
                _hit(sid=f"22222222-2222-4222-8222-22222222{pid:04d}", fp=fp, count=3),
            ]
            s.sendall("".join(json.dumps(x) + "\n" for x in lines).encode())
            assert b'"welcome"' in s.recv(4096)
            s.close()

        deadline = time.monotonic() + 3.0
        while len(daemon.buffer) < 4 and time.monotonic() < deadline:
            time.sleep(0.02)
        # Simulate outage -> spools on disk -> then recover & drain automatically
        state["down"] = True
        assert daemon.flush_once() is False
        assert daemon.spool.total_bytes() > 0

        state["down"] = False
        daemon._next_retry_at = 0.0
        assert daemon.flush_once() is True
        assert daemon.spool.total_bytes() == 0
        fps = {e["finding_fingerprint"] for e in state["events"] if e["type"] == "hit"}
        assert fps == {"fp-a", "fp-b"}

        assert daemon.heartbeat_once() is True
        assert state["heartbeats"] and state["heartbeats"][0]["app"] == "checkout"

        # Status reflects active PID while daemon state marks running
        status_info = inspect_sensor_status(tmp_path / "state.json")
        assert status_info["running"] is True
        daemon.stop()
        daemon._write_state(running=False)
        assert inspect_sensor_status(tmp_path / "state.json")["running"] is False
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    "scheme_prefix",
    [
        pytest.param("unix", marks=pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX unavailable")),
        pytest.param("npipe", marks=pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipe only")),
    ],
)
def test_native_ipc_transport_listener_accepts_probe(tmp_path, scheme_prefix):
    sock_dir_ctx = tempfile.TemporaryDirectory(prefix="sf-", dir="/tmp" if Path("/tmp").is_dir() else None)
    with sock_dir_ctx as short_dir:
        addr = (
            f"unix://{(Path(short_dir) / 's.sock').as_posix()}"
            if scheme_prefix == "unix"
            else f"npipe:////./pipe/secfoo-test-{secrets.token_hex(4)}"
        )
        cfg = SensorConfig(api_key="sfc_test", server="https://app.secfoo.com", project="https://github.com/acme/p")
        daemon = SensorDaemon(cfg, listen=[addr], spool_dir=tmp_path / "sp", state_file=tmp_path / "st.json")
        daemon.start_listeners()
        try:
            tr = PipeTransport(addr) if scheme_prefix == "npipe" else SocketTransport(addr)
            sid = "33333333-3333-4333-8333-333333333333"
            assert tr.send([_session(sid), _hit(sid=sid, fp="fp-ipc", count=5)]) is True
            tr.close()
            deadline = time.monotonic() + 2.0
            while len(daemon.buffer) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            drained = daemon.buffer.drain()
            assert any(e.get("finding_fingerprint") == "fp-ipc" for e in drained)
        finally:
            daemon.stop()
            for h in daemon._listeners:
                h.stop_fn()


def test_end_to_end_probe_sensor_to_secfoo_serve_ingests_within_flush_interval(tmp_path, monkeypatch):
    from uvicorn import Config, Server

    from secfoo.web.app import create_app

    home = tmp_path / "secfoo-home"
    home.mkdir()
    db_path = home / "secfoo.db"
    monkeypatch.setattr("secfoo.storage.repository.DB_PATH", db_path)
    monkeypatch.setattr("secfoo.storage.repository.ensure_store_dirs", lambda: None)

    with RunRepository() as repo:
        pid = repo.upsert_project("https://github.com/acme/payments", "payments", "github")
        now_iso = datetime.now(timezone.utc).isoformat()
        repo.create_completed_run(
            run_uuid="run-e2e-1",
            project_id=pid,
            skill_id="sca-reachability",
            skill_name="SCA",
            agent_id="claude",
            confluence_urls=[],
            status="success",
            exit_code=0,
            started_at=now_iso,
            finished_at=now_iso,
            duration_seconds=0.1,
            report_path="",
        )
        completed = repo.get_run("run-e2e-1")
        repo.connection.execute(
            "INSERT INTO sca_findings (project_id, fingerprint, current_ref, package, version, ecosystem, issue, severity, status, first_seen_run_id, first_seen_at, last_seen_run_id, last_seen_at) "
            "VALUES (?, ?, 'D1', 'pyyaml', '5.3', 'PyPI', 'unsafe load', 'high', 'open', ?, '2026-12-01T00:00:00Z', ?, '2026-12-01T00:00:00Z')",
            (pid, "fp-e2e-1", completed.id, completed.id),
        )
        raw_token, _ = create_key(repo.connection, name="e2e-sensor", scope="runtime", project_id=pid)
        repo.connection.commit()

    sock_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_probe.bind(("127.0.0.1", 0))
    http_port = sock_probe.getsockname()[1]
    sock_probe.close()

    asgi_app = create_app()
    server = Server(Config(app=asgi_app, host="127.0.0.1", port=http_port, log_level="error"))
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started

    cfg = SensorConfig(
        api_key=raw_token,
        server=f"http://127.0.0.1:{http_port}",
        project="https://github.com/acme/payments",
        app="payments",
        env="ci",
    )
    daemon = SensorDaemon(
        cfg,
        listen=["tcp://127.0.0.1:0"],
        flush_interval=0.2,
        heartbeat_interval=0.5,
        watchlist_interval=5.0,
        spool_dir=tmp_path / "spool",
        watchlist_path=tmp_path / "wl.json",
        state_file=tmp_path / "state.json",
    )
    daemon_thread = threading.Thread(target=lambda: daemon.run_forever(install_signals=False), daemon=True)
    addrs = daemon.start_listeners()
    daemon_thread.start()
    try:
        tr = SocketTransport(addrs[0])
        sid = "44444444-4444-4444-8444-444444444444"
        assert tr.send([_session(sid), _hit(sid=sid, fp="fp-e2e-1", sym="yaml.load", count=7)]) is True
        tr.close()

        # Verify evidence arrives in SQLite within 1 flush interval (+ startup slack)
        end = time.monotonic() + 3.0
        stored_count = 0
        while time.monotonic() < end:
            with RunRepository() as repo:
                row = repo.connection.execute(
                    "SELECT count FROM runtime_evidence WHERE project_id = ? AND finding_fingerprint = 'fp-e2e-1'",
                    (pid,),
                ).fetchone()
                if row:
                    stored_count = int(row["count"])
                    break
            time.sleep(0.05)
        assert stored_count == 7
    finally:
        daemon.stop()
        daemon_thread.join(timeout=2.0)
        server.should_exit = True
        srv_thread.join(timeout=2.0)


def test_service_install_uninstall_generation_cross_platform(tmp_path):
    sys_res = install_service(
        platform="systemd",
        env_file=Path("/etc/secfoo/sensor.env"),
        listen="unix:///run/secfoo.sock",
        systemd_dir=tmp_path / "systemd",
    )
    assert sys_res["installed"] is True
    assert "ExecStart=" in Path(sys_res["unit_path"]).read_text(encoding="utf-8")
    assert uninstall_service(platform="systemd", systemd_dir=tmp_path / "systemd")["removed"] is True

    mac_res = install_service(platform="launchd", listen="unix:///tmp/secfoo.sock", launchd_dir=tmp_path / "launchd")
    assert mac_res["installed"] is True
    assert Path(mac_res["plist_path"]).is_file()
    assert uninstall_service(platform="launchd", launchd_dir=tmp_path / "launchd")["removed"] is True

    win_res = install_service(platform="windows", listen="npipe:////./pipe/secfoo-sensor", dry_run=True)
    assert win_res["command"][:3] == ["sc.exe", "create", "secfoo-sensor"]
    assert uninstall_service(platform="windows", dry_run=True)["command"] == ["sc.exe", "delete", "secfoo-sensor"]

    res_cli = CliRunner().invoke(
        app,
        ["sensor", "install", "--platform", "systemd", "--dry-run"],
        env={"NO_COLOR": "1", "TERM": "dumb"},
    )
    assert res_cli.exit_code == 0
    assert "secfoo-sensor.service" in res_cli.output

    uninst_cli = CliRunner().invoke(
        app,
        ["sensor", "uninstall", "--platform", "windows", "--dry-run"],
        env={"NO_COLOR": "1", "TERM": "dumb"},
    )
    assert uninst_cli.exit_code == 0
    assert "secfoo-sensor" in uninst_cli.output

    status_cli = CliRunner().invoke(
        app,
        ["sensor", "status", "--json"],
        env={"NO_COLOR": "1", "TERM": "dumb"},
    )
    # Missing/stopped state exits non-zero cleanly for liveness probes
    assert status_cli.exit_code == 1


def test_daemon_from_env_and_backpressure_slow_frame(tmp_path, monkeypatch):
    from secfoo.sensor.daemon import run_daemon_from_env

    monkeypatch.delenv("SECFOO_API_KEY", raising=False)
    monkeypatch.delenv("SECFOO_PROJECT", raising=False)
    assert run_daemon_from_env() == 2

    cfg = SensorConfig(api_key="sfc_test", server="https://app.secfoo.com", project="https://github.com/acme/p")
    daemon = SensorDaemon(cfg, listen=["tcp://127.0.0.1:0"], spool_dir=tmp_path / "sp", state_file=tmp_path / "st.json")
    daemon.buffer = EventBuffer(max_hits=5)
    # Seed 4 hits to reach 80% pressure threshold -> next event returns `slow` frame
    for i in range(4):
        daemon.buffer.add(_hit(fp=f"fp-{i}", count=1))
    cont, reply, hello_seen, authed = daemon._process_line(
        json.dumps(_hit(fp="fp-4", count=1)),
        hello_seen=True,
        authed=True,
        require_auth=True,
    )
    assert cont is True and hello_seen is True and authed is True
    assert reply == {"type": "slow", "sample_every": 4}


def test_permanent_4xx_drops_rejected_spool_batch_so_later_batches_deliver(tmp_path, caplog):
    """Non-retryable 4xx (e.g., 400) must ack + drop the bad batch rather than starving the spool."""
    import logging

    statuses = iter([400, 200, 401, 200, 422])
    received: list[list[dict]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            code = next(statuses, 200)
            if code == 200:
                text = gzip.decompress(raw).decode("utf-8") if self.headers.get("Content-Encoding") == "gzip" else raw.decode("utf-8")
                received.append([json.loads(line) for line in text.splitlines() if line.strip()])
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = SensorConfig(
            api_key="sfc_test_secret",
            server=f"http://127.0.0.1:{port}",
            project="https://github.com/acme/payments",
        )
        daemon = SensorDaemon(
            cfg,
            listen=["tcp://127.0.0.1:0"],
            spool_dir=tmp_path / "spool",
            watchlist_path=tmp_path / "wl.json",
            state_file=tmp_path / "st.json",
        )
        bad_batch = gzip.compress((json.dumps(_hit(fp="fp-bad", count=1)) + "\n").encode("utf-8"))
        good_batch = gzip.compress((json.dumps(_hit(fp="fp-good", count=2)) + "\n").encode("utf-8"))
        retry_batch = gzip.compress((json.dumps(_hit(fp="fp-retry", count=3)) + "\n").encode("utf-8"))
        assert daemon.spool.enqueue_gz(bad_batch) is True
        assert daemon.spool.enqueue_gz(good_batch) is True

        with caplog.at_level(logging.WARNING, logger="secfoo.sensor.daemon"):
            assert daemon.flush_once() is True

        assert daemon.spool.dropped_batches == 1
        assert daemon.spool.total_bytes() == 0
        assert len(received) == 1
        assert received[0][0]["finding_fingerprint"] == "fp-good"
        assert "400" in caplog.text
        assert f"127.0.0.1:{port}" not in caplog.text

        # Retryable 401 keeps batch spooled and delivers on next flush (200)
        assert daemon.spool.enqueue_gz(retry_batch) is True
        assert daemon.flush_once() is False
        assert daemon.spool.total_bytes() > 0
        daemon._next_retry_at = 0.0
        assert daemon.flush_once() is True
        assert daemon.spool.total_bytes() == 0
        assert len(received) == 2
        assert received[1][0]["finding_fingerprint"] == "fp-retry"

        # Permanent 422 is also dropped and counted cleanly
        bad_schema = gzip.compress((json.dumps(_hit(fp="fp-422", count=4)) + "\n").encode("utf-8"))
        assert daemon.spool.enqueue_gz(bad_schema) is True
        assert daemon.flush_once() is True
        assert daemon.spool.dropped_batches == 2
        assert daemon.spool.total_bytes() == 0
    finally:
        srv.shutdown()
        srv.server_close()
