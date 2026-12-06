"""Standalone runtime sensor daemon (`secfoo sensor`) (#67).

Runs alongside applications as a sidecar or host daemon, accepting #73 streams
over loopback TCP, Unix domain sockets, or Windows named pipes, aggregating
hits in bounded memory, spooling to disk when offline, polling watchlists with
ETag, and forwarding batches + heartbeats to `secfoo serve` (#66).
"""

from __future__ import annotations

import asyncio
import ctypes
import hmac
import ipaddress
import json
import logging
import os
import platform
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from secfoo import __version__
from secfoo.runtime.client import SensorConfig
from secfoo.runtime.protocol import PROTOCOL_VERSION, ProtocolError, validate_message

DEFAULT_FLUSH_INTERVAL = 5.0
DEFAULT_HEARTBEAT_INTERVAL = 30.0
DEFAULT_WATCHLIST_POLL_INTERVAL = 300.0
DEFAULT_MAX_SPOOL_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_MAX_PENDING_LINES = 10_000
DEFAULT_TCP_ADDR = "tcp://127.0.0.1:7461"

logger = logging.getLogger(__name__)


class SensorDaemonError(RuntimeError):
    """Raised on invalid listener configuration or unsafe bind targets."""


@dataclass(frozen=True)
class ListenSpec:
    """Parsed listener URI (`tcp://`, `unix://`, or `npipe://`)."""

    scheme: str  # "tcp" | "unix" | "npipe"
    raw: str
    host: str = ""
    port: int = 0
    path: str = ""


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().strip("[]").rstrip(".").lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def parse_listen_uri(uri: str) -> ListenSpec:
    """Parse and validate a `--listen` URI. Never allows routable TCP binds."""
    raw = uri.strip()
    if raw.startswith("tcp://"):
        rest = raw[len("tcp://") :]
        host, sep, port_raw = rest.rpartition(":")
        if not sep or not host or not port_raw:
            raise SensorDaemonError(f"invalid tcp:// listener {uri!r}; expected tcp://127.0.0.1:PORT")
        if not _is_loopback_host(host):
            raise SensorDaemonError(
                f"refusing to bind routable address {host!r}; `secfoo sensor` only listens on loopback, unix://, or npipe://"
            )
        try:
            port = int(port_raw)
        except ValueError as exc:
            raise SensorDaemonError(f"invalid TCP port in {uri!r}") from exc
        if port < 0 or port > 65535:
            raise SensorDaemonError(f"TCP port out of range in {uri!r}")
        return ListenSpec(scheme="tcp", raw=raw, host=host.strip("[]"), port=port)

    if raw.startswith("unix://"):
        sock_path = raw[len("unix://") :]
        if not sock_path:
            raise SensorDaemonError(f"empty unix:// socket path in {uri!r}")
        return ListenSpec(scheme="unix", raw=raw, path=sock_path)

    if raw.startswith("npipe://"):
        pipe_path = raw[len("npipe://") :]
        if pipe_path.startswith("//./pipe/"):
            pipe_path = r"\\.\pipe\\" + pipe_path[len("//./pipe/") :]
        elif not pipe_path.startswith(r"\\.\pipe\\"):
            raise SensorDaemonError(
                f"invalid npipe:// URI {uri!r}; expected npipe:////./pipe/<name>"
            )
        return ListenSpec(scheme="npipe", raw=raw, path=pipe_path)

    raise SensorDaemonError(f"unsupported listener URI {uri!r}; use tcp://, unix://, or npipe://")


class DiskSpool:
    """Bounded FIFO disk spool that drops the oldest batches first when full."""

    def __init__(self, spool_dir: Path, max_bytes: int = DEFAULT_MAX_SPOOL_BYTES) -> None:
        self.spool_dir = spool_dir
        self.max_bytes = max(128, max_bytes)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = self._discover_next_seq()
        self.dropped_batches = 0
        self.dropped_events = 0

    def _discover_next_seq(self) -> int:
        existing = sorted(self.spool_dir.glob("batch-*.ndjson"))
        if not existing:
            return 1
        try:
            return int(existing[-1].stem.split("-", 1)[1]) + 1
        except (IndexError, ValueError):
            return len(existing) + 1

    def _files(self) -> list[Path]:
        return sorted(self.spool_dir.glob("batch-*.ndjson"))

    def current_bytes(self) -> int:
        return sum(p.stat().st_size for p in self._files() if p.exists())

    def enqueue(self, lines: list[str]) -> None:
        if not lines:
            return
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        with self._lock:
            if len(payload) > self.max_bytes:
                # Single batch exceeds total spool capacity: count as dropped
                self.dropped_batches += 1
                self.dropped_events += len(lines)
                return

            files = self._files()
            total = sum(p.stat().st_size for p in files if p.exists())
            while files and (total + len(payload) > self.max_bytes):
                oldest = files.pop(0)
                try:
                    size = oldest.stat().st_size
                    count = sum(1 for ln in oldest.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip())
                    oldest.unlink(missing_ok=True)
                    total -= size
                    self.dropped_batches += 1
                    self.dropped_events += count
                except OSError:
                    break

            target = self.spool_dir / f"batch-{self._seq:08d}.ndjson"
            self._seq += 1
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(payload)
            os.replace(tmp, target)

    def drain_oldest(self, limit: int = 10) -> list[tuple[Path, list[str]]]:
        with self._lock:
            out: list[tuple[Path, list[str]]] = []
            for p in self._files()[:limit]:
                try:
                    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    out.append((p, lines))
                except OSError:
                    continue
            return out

    def ack(self, batch_path: Path) -> None:
        with self._lock:
            batch_path.unlink(missing_ok=True)


class HitAggregator:
    """Merges #53 events in bounded memory per (session, fingerprint, symbol, route, auth)."""

    def __init__(self, max_pending: int = DEFAULT_MAX_PENDING_LINES) -> None:
        self.max_pending = max(100, max_pending)
        self._lock = threading.Lock()
        self._other_events: list[dict[str, Any]] = []
        self._hits: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
        self.dropped_memory = 0

    def add_event(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind in ("hello", "auth", "welcome", "slow"):
            return
        with self._lock:
            if kind == "hit":
                key = (
                    str(event.get("session", "")),
                    str(event.get("finding_fingerprint", "")),
                    str(event.get("symbol", "")),
                    str(event.get("route", "")),
                    str(event.get("auth", "")),
                )
                existing = self._hits.get(key)
                if existing is None:
                    if len(self._hits) + len(self._other_events) >= self.max_pending:
                        self.dropped_memory += 1
                        return
                    self._hits[key] = dict(event)
                else:
                    existing["count"] = max(int(existing.get("count", 0)), int(event.get("count", 0)))
                    if event.get("last_seen"):
                        existing["last_seen"] = event["last_seen"]
                    if not existing.get("first_seen") and event.get("first_seen"):
                        existing["first_seen"] = event["first_seen"]
                    if not existing.get("entry_frame") and event.get("entry_frame"):
                        existing["entry_frame"] = event["entry_frame"]
                return

            if len(self._hits) + len(self._other_events) >= self.max_pending:
                self.dropped_memory += 1
                return
            self._other_events.append(dict(event))

    def drain_lines(self) -> list[str]:
        with self._lock:
            if not self._other_events and not self._hits:
                return []
            events = [*self._other_events, *self._hits.values()]
            self._other_events.clear()
            self._hits.clear()
        return [json.dumps(ev, separators=(",", ":")) for ev in events]


class ServerTransport:
    """HTTPS/loopback-HTTP client forwarding events, heartbeats, and ETag watchlist polls."""

    def __init__(self, config: SensorConfig, *, timeout: float = 5.0) -> None:
        self.config = config
        self.timeout = timeout
        self._etag: str | None = None

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        hdr = {
            "Authorization": f"Bearer {self.config.api_key}",
            "User-Agent": f"secfoo-sensor/{__version__}",
        }
        if extra:
            hdr.update(extra)
        return hdr

    def _query(self, include_app_env: bool = True) -> str:
        params: dict[str, str] = {"project": self.config.project}
        if include_app_env:
            if self.config.app:
                params["app"] = self.config.app
            if self.config.env:
                params["env"] = self.config.env
        return urllib.parse.urlencode(params)

    def fetch_watchlist(self, out_path: Path) -> bool:
        """Poll GET /api/runtime/v1/watchlist with ETag; writes atomically on 200 OK."""
        url = f"{self.config.url('watchlist')}?{self._query(include_app_env=False)}"
        headers = self._headers()
        if self._etag:
            headers["If-None-Match"] = self._etag
        req = urllib.request.Request(url, headers=headers, method="GET")  # nosec B310 -- validated https/loopback
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                if resp.status == 304:
                    return False
                body = resp.read()
                etag = resp.headers.get("ETag")
                if etag:
                    self._etag = etag
                out_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = out_path.with_suffix(".tmp")
                tmp.write_bytes(body)
                os.replace(tmp, out_path)
                return True
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return False
            return False
        except (urllib.error.URLError, OSError, TimeoutError):
            return False

    def post_events(self, lines: list[str]) -> str:
        """POST an NDJSON event batch. Returns `'ok'`, `'reject'` (4xx permanent), or `'retry'`."""
        if not lines:
            return "ok"
        url = f"{self.config.url('events')}?{self._query(include_app_env=True)}"
        body = ("\n".join(lines) + "\n").encode("utf-8")
        req = urllib.request.Request(  # nosec B310
            url,
            data=body,
            headers=self._headers({"Content-Type": "application/x-ndjson"}),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                return "ok" if 200 <= resp.status < 300 else "retry"
        except urllib.error.HTTPError as exc:
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                logger.warning("Dropping rejected runtime event batch (HTTP %s)", exc.code)
                return "reject"
            return "retry"
        except (urllib.error.URLError, OSError, TimeoutError):
            return "retry"

    def post_heartbeat(self, payload: dict[str, Any]) -> bool:
        url = f"{self.config.url('heartbeat')}?{self._query(include_app_env=False)}"
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(  # nosec B310
            url,
            data=body,
            headers=self._headers({"Content-Type": "application/json"}),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                return 200 <= resp.status < 300
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, TimeoutError):
            return False


class _WindowsNamedPipeServer:
    """Minimal multi-client Win32 named pipe listener (`npipe:////./pipe/...`)."""

    PIPE_ACCESS_DUPLEX = 0x00000003
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    PIPE_UNLIMITED_INSTANCES = 255
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    def __init__(self, pipe_name: str, on_line: Any) -> None:
        self.pipe_name = pipe_name
        self.on_line = on_line
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if sys.platform != "win32":
            return
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="secfoo-npipe-accept")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if sys.platform == "win32":
            # Wake blocking ConnectNamedPipe cleanly by opening a dummy client handle
            try:
                with open(self.pipe_name, "r+b", buffering=0):
                    pass
            except OSError:
                # Pipe server already shut down or closed cleanly.
                logger.debug("Named pipe wakeup skipped during shutdown")

    def _accept_loop(self) -> None:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        while not self._stop.is_set():
            handle = kernel32.CreateNamedPipeW(
                self.pipe_name,
                self.PIPE_ACCESS_DUPLEX,
                self.PIPE_TYPE_BYTE | self.PIPE_WAIT,
                self.PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                None,
            )
            if handle == self.INVALID_HANDLE_VALUE:
                time.sleep(0.05)
                continue
            connected = kernel32.ConnectNamedPipe(handle, None) != 0
            if not connected and kernel32.GetLastError() == 535:  # ERROR_PIPE_CONNECTED
                connected = True
            if self._stop.is_set() or not connected:
                kernel32.CloseHandle(handle)
                continue
            t = threading.Thread(target=self._handle_client, args=(handle,), daemon=True)
            t.start()

    def _handle_client(self, handle: int) -> None:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        buf = ctypes.create_string_buffer(65536)
        read_bytes = ctypes.c_ulong(0)
        pending = b""
        try:
            while not self._stop.is_set():
                ok = kernel32.ReadFile(handle, buf, 65536, ctypes.byref(read_bytes), None)
                if not ok or read_bytes.value == 0:
                    break
                pending += buf.raw[: read_bytes.value]
                while b"\n" in pending:
                    raw_line, pending = pending.split(b"\n", 1)
                    resp = self.on_line(raw_line.decode("utf-8", errors="replace"))
                    if resp is not None:
                        out = (resp + "\n").encode("utf-8")
                        written = ctypes.c_ulong(0)
                        kernel32.WriteFile(handle, out, len(out), ctypes.byref(written), None)
        finally:
            kernel32.FlushFileBuffers(handle)
            kernel32.DisconnectNamedPipe(handle)
            kernel32.CloseHandle(handle)


@dataclass
class SensorDaemon:
    """Standalone `secfoo sensor` runtime daemon."""

    config: SensorConfig
    listen_uris: list[str] = field(default_factory=lambda: [DEFAULT_TCP_ADDR])
    watchlist_out: Path = field(default_factory=lambda: Path("secfoo-watchlist.json"))
    spool_dir: Path = field(default_factory=lambda: Path(".secfoo-spool"))
    status_file: Path = field(default_factory=lambda: Path(".secfoo-sensor-status.json"))
    flush_interval: float = DEFAULT_FLUSH_INTERVAL
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL
    watchlist_poll_interval: float = DEFAULT_WATCHLIST_POLL_INTERVAL
    max_spool_bytes: int = DEFAULT_MAX_SPOOL_BYTES
    max_pending_lines: int = DEFAULT_MAX_PENDING_LINES
    probe_key: str = ""
    inspect_binaries: list[Path] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.specs = [parse_listen_uri(u) for u in (self.listen_uris or [DEFAULT_TCP_ADDR])]
        if not self.probe_key:
            self.probe_key = os.environ.get("SECFOO_SENSOR_KEY", "").strip()
        self.sensor_id = f"secfoo-sensor-{uuid.uuid4().hex[:12]}"
        self.aggregator = HitAggregator(max_pending=self.max_pending_lines)
        self.spool = DiskSpool(self.spool_dir, max_bytes=self.max_spool_bytes)
        self.transport = ServerTransport(self.config)
        self._stop_event = asyncio.Event()
        self._servers: list[asyncio.AbstractServer] = []
        self._npipe_servers: list[_WindowsNamedPipeServer] = []
        self._active_clients = 0
        self._total_received = 0
        self._total_forwarded = 0
        self._permanent_dropped_events = 0
        self._last_reported_dropped = 0
        self._last_flush_at: str | None = None
        self._last_heartbeat_at: str | None = None
        self._started_at = datetime.now(timezone.utc).isoformat()
        self.bound_addresses: list[str] = []

    def handle_probe_line(
        self,
        raw_line: str,
        *,
        require_auth: bool = False,
        auth_state: dict[str, bool] | None = None,
    ) -> str | None:
        text = raw_line.strip()
        if not text:
            return None
        try:
            msg = validate_message(json.loads(text))
        except (json.JSONDecodeError, ProtocolError):
            return None
        self._total_received += 1
        kind = msg.get("type")
        if kind == "hello":
            welcome = {
                "type": "welcome",
                "protocol": PROTOCOL_VERSION,
                "flush_interval": self.flush_interval,
            }
            return json.dumps(welcome, separators=(",", ":"))
        if kind == "auth":
            if auth_state is not None:
                provided = str(msg.get("key") or msg.get("token") or "")
                ok = bool(self.probe_key) and hmac.compare_digest(provided, self.probe_key)
                auth_state["authenticated"] = ok
                if not ok:
                    auth_state["close"] = True
            return None
        if require_auth and (auth_state is None or not auth_state.get("authenticated")):
            if auth_state is not None:
                auth_state["close"] = True
            return None
        self.aggregator.add_event(msg)
        return None

    async def _handle_stream_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        is_tcp: bool = True,
    ) -> None:
        self._active_clients += 1
        require_auth = is_tcp and bool(self.probe_key)
        auth_state = {"authenticated": not require_auth, "close": False}
        try:
            while not self._stop_event.is_set():
                line = await reader.readline()
                if not line:
                    break
                reply = self.handle_probe_line(
                    line.decode("utf-8", errors="replace"),
                    require_auth=require_auth,
                    auth_state=auth_state,
                )
                if auth_state["close"]:
                    break
                if reply is not None:
                    writer.write((reply + "\n").encode("utf-8"))
                    await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError) as exc:
            # Fail-open: disconnect errors from a probe never disrupt the sensor.
            logger.debug("Probe stream disconnected: %s", exc)
        finally:
            self._active_clients = max(0, self._active_clients - 1)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError as exc:
                # Socket already closed by peer during teardown.
                logger.debug("Stream close error ignored: %s", exc)

    def collect_binary_inventory(self) -> None:
        if not self.inspect_binaries:
            return
        from secfoo.runtime.binary_inventory import (
            inspect_go_binary,
            inspect_rust_binary,
        )

        for bin_path in self.inspect_binaries:
            if not bin_path.is_file():
                continue
            res = inspect_go_binary(bin_path, service=self.config.app or bin_path.name, env=self.config.env or "prod")
            if res.status != "available":
                res = inspect_rust_binary(bin_path, service=self.config.app or bin_path.name, env=self.config.env or "prod")
            for ev in res.events:
                self.aggregator.add_event(ev)

    async def start_listeners(self) -> None:
        self.bound_addresses.clear()
        for spec in self.specs:
            if spec.scheme == "tcp":
                srv = await asyncio.start_server(self._handle_stream_client, spec.host, spec.port)
                self._servers.append(srv)
                sock = srv.sockets[0]
                addr = sock.getsockname()
                self.bound_addresses.append(f"tcp://{addr[0]}:{addr[1]}")
            elif spec.scheme == "unix":
                sock_file = Path(spec.path)
                sock_file.parent.mkdir(parents=True, exist_ok=True)
                sock_file.unlink(missing_ok=True)
                start_unix = getattr(asyncio, "start_unix_server", None)
                if start_unix is None:
                    raise SensorDaemonError("unix:// listeners are not supported by asyncio on this platform")
                srv = await start_unix(
                    lambda r, w: self._handle_stream_client(r, w, is_tcp=False),
                    path=str(sock_file),
                )
                self._servers.append(srv)
                self.bound_addresses.append(f"unix://{sock_file}")
            elif spec.scheme == "npipe":
                if sys.platform != "win32":
                    raise SensorDaemonError("npipe:// listeners are only supported on Windows")
                npipe = _WindowsNamedPipeServer(spec.path, self.handle_probe_line)
                npipe.start()
                self._npipe_servers.append(npipe)
                self.bound_addresses.append(spec.raw)

    async def flush_once(self) -> bool:
        # 1. Drain oldest spooled batches first when server is reachable
        for batch_path, lines in self.spool.drain_oldest(limit=10):
            outcome = await asyncio.to_thread(self.transport.post_events, lines)
            if outcome == "ok":
                self.spool.ack(batch_path)
                self._total_forwarded += len(lines)
            elif outcome == "reject":
                # Permanent 4xx rejection: drop batch so it doesn't block the queue forever.
                self.spool.ack(batch_path)
                self._permanent_dropped_events += len(lines)
            else:
                # Server still down or transient 408/429/5xx; spool any newly aggregated lines too
                new_lines = self.aggregator.drain_lines()
                if new_lines:
                    self.spool.enqueue(new_lines)
                self._write_status(running=True)
                return False

        # 2. Forward newly aggregated lines
        new_lines = self.aggregator.drain_lines()
        if new_lines:
            outcome = await asyncio.to_thread(self.transport.post_events, new_lines)
            if outcome == "ok":
                self._total_forwarded += len(new_lines)
                self._last_flush_at = datetime.now(timezone.utc).isoformat()
            elif outcome == "reject":
                self._permanent_dropped_events += len(new_lines)
            else:
                self.spool.enqueue(new_lines)
                self._write_status(running=True)
                return False

        self._write_status(running=True)
        return True

    async def heartbeat_once(self) -> bool:
        total_dropped = (
            self.spool.dropped_events + self.aggregator.dropped_memory + self._permanent_dropped_events
        )
        delta_dropped = max(0, total_dropped - self._last_reported_dropped)
        payload = {
            "sensor_id": self.sensor_id,
            "version": __version__,
            "app": self.config.app,
            "env": self.config.env,
            "instances": self._active_clients,
            "dropped": delta_dropped,
        }
        ok = await asyncio.to_thread(self.transport.post_heartbeat, payload)
        if ok:
            self._last_reported_dropped = total_dropped
            self._last_heartbeat_at = datetime.now(timezone.utc).isoformat()
        self._write_status(running=True)
        return ok

    async def poll_watchlist_once(self) -> bool:
        return await asyncio.to_thread(self.transport.fetch_watchlist, self.watchlist_out)

    def _write_status(self, *, running: bool) -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "running": running,
            "sensor_id": self.sensor_id,
            "pid": os.getpid(),
            "started_at": self._started_at,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "listeners": self.bound_addresses,
            "active_clients": self._active_clients,
            "total_received": self._total_received,
            "total_forwarded": self._total_forwarded,
            "spool_bytes": self.spool.current_bytes(),
            "dropped_batches": self.spool.dropped_batches,
            "dropped_events": (
                self.spool.dropped_events + self.aggregator.dropped_memory + self._permanent_dropped_events
            ),
            "last_flush_at": self._last_flush_at,
            "last_heartbeat_at": self._last_heartbeat_at,
        }
        tmp = self.status_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.status_file)

    async def run(self) -> None:
        self.collect_binary_inventory()
        await self.start_listeners()
        await self.poll_watchlist_once()
        await self.heartbeat_once()
        self._write_status(running=True)

        next_flush = time.monotonic() + self.flush_interval
        next_hb = time.monotonic() + self.heartbeat_interval
        next_wl = time.monotonic() + self.watchlist_poll_interval
        backoff = self.flush_interval

        try:
            while not self._stop_event.is_set():
                now = time.monotonic()
                if now >= next_flush:
                    ok = await self.flush_once()
                    backoff = self.flush_interval if ok else min(backoff * 2.0, 60.0)
                    next_flush = now + backoff
                if now >= next_hb:
                    await self.heartbeat_once()
                    next_hb = now + self.heartbeat_interval
                if now >= next_wl:
                    await self.poll_watchlist_once()
                    next_wl = now + self.watchlist_poll_interval

                sleep_for = min(0.25, max(0.02, min(next_flush, next_hb, next_wl) - time.monotonic()))
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=sleep_for)
                except asyncio.TimeoutError:
                    continue
        finally:
            await self.flush_once()
            await self.stop()

    async def stop(self) -> None:
        self._stop_event.set()
        for srv in self._servers:
            srv.close()
        for npipe in self._npipe_servers:
            npipe.stop()
        self._write_status(running=False)


def render_service_manifest(
    *,
    listen_uris: list[str],
    secfoo_bin: str = "secfoo",
    target_os: str | None = None,
) -> tuple[str, str]:
    """Return `(filename, content)` for systemd, launchd, or Windows Service setup."""
    plat = (target_os or sys.platform).lower()
    listen_flags = " ".join(f"--listen {u}" for u in listen_uris)
    if plat.startswith("linux"):
        unit = (
            "[Unit]\n"
            "Description=Secfoo Standalone Runtime Sensor\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"ExecStart={secfoo_bin} sensor run {listen_flags}\n"
            "Restart=on-failure\n"
            "RestartSec=5\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        return "secfoo-sensor.service", unit

    if plat == "darwin":
        listen_args = [part for u in listen_uris for part in ("--listen", u)]
        args_xml = "\n".join(
            f"    <string>{part}</string>"
            for part in [secfoo_bin, "sensor", "run", *listen_args]
        )
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n<dict>\n'
            "  <key>Label</key><string>com.secfoo.sensor</string>\n"
            "  <key>ProgramArguments</key>\n  <array>\n"
            f"{args_xml}\n  </array>\n"
            "  <key>KeepAlive</key><true/>\n"
            "</dict>\n</plist>\n"
        )
        return "com.secfoo.sensor.plist", plist

    # Windows Service wrapper script / sc.exe command
    ps1 = (
        f"# Explicit Windows service registration for Secfoo Sensor ({platform.system()})\n"
        f'$binPath = "`"{secfoo_bin}`" sensor run {listen_flags}"\n'
        'sc.exe create SecfooSensor binPath= $binPath start= demand DisplayName= "Secfoo Runtime Sensor"\n'
    )
    return "install-secfoo-sensor.ps1", ps1
