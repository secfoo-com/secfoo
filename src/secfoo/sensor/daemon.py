"""Standalone runtime sensor sidecar / host daemon (#67).

Receives newline-framed #73 event streams from in-process runtime probes over
Unix sockets, loopback TCP, or Windows named pipes, coalesces running totals in
memory, polls /watchlist with ETag, heartbeats every 30s, and spools gzipped
NDJSON batches to disk when the upstream #66 server is unreachable.
"""

from __future__ import annotations

import contextlib
import gzip
import hmac
import ipaddress
import json
import logging
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from secfoo.__about__ import __version__
from secfoo.config import STORE_DIR, write_private_text
from secfoo.runtime.client import SensorConfig, SensorConfigError, load_sensor_config
from secfoo.runtime.evidence import MAX_LINE_BYTES, EvidenceError, validate_event
from secfoo.runtime.protocol import PROTOCOL_VERSION, ProtocolError, validate_control

logger = logging.getLogger(__name__)

DEFAULT_FLUSH_SECONDS = 5.0
DEFAULT_HEARTBEAT_SECONDS = 30.0
DEFAULT_WATCHLIST_SECONDS = 300.0
DEFAULT_MAX_SPOOL_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_HTTP_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_BACKOFF_SECONDS = 60.0
_RETRYABLE_HTTP_STATUS_CODES = frozenset({401, 403, 408, 429})
MAX_BUFFERED_HITS = 50_000
MAX_BUFFERED_LOADS = 10_000
MAX_BUFFERED_SESSIONS = 5_000
PRESSURE_RATIO = 0.8

DEFAULT_STATE_PATH = STORE_DIR / "sensor-state.json"
DEFAULT_SPOOL_DIR = STORE_DIR / "sensor-spool"
DEFAULT_WATCHLIST_PATH = STORE_DIR / "sensor-watchlist.json"


class SensorListenError(ValueError):
    """Raised when a `--listen` address is malformed or exposes a non-loopback port."""


def default_listen_address() -> str:
    """Return platform-appropriate local IPC listen address."""
    if sys.platform == "win32":
        return "npipe:////./pipe/secfoo-sensor"
    sock_dir = Path("/var/run/secfoo")
    if sock_dir.exists() and os.access(sock_dir, os.W_OK):
        return "unix:///var/run/secfoo/sensor.sock"
    return f"unix://{(STORE_DIR / 'sensor.sock').as_posix()}"


def _normalize_loopback_host(host: str) -> str:
    clean = host.strip().lower()
    if clean in {"localhost", "127.0.0.1"}:
        return "127.0.0.1"
    if clean == "::1":
        return "::1"
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return ""
    return str(addr) if addr.is_loopback else ""


def parse_listen_address(address: str) -> tuple[str, Any]:
    """Validate and parse `--listen` URI into `(scheme, target)`.

    Refuses non-loopback `tcp://` hosts so a sidecar or host daemon never binds
    a routable interface accidentally (#67).
    """
    raw = (address or "").strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme == "tcp":
        host = _normalize_loopback_host(parsed.hostname or "")
        if not host:
            raise SensorListenError(
                f"Refusing non-loopback tcp:// listen address {address!r}; bind 127.0.0.1, ::1, or localhost."
            )
        try:
            port = parsed.port
        except ValueError as exc:
            raise SensorListenError(f"Invalid port in tcp:// listen address {address!r}.") from exc
        if port is None:
            raise SensorListenError(f"tcp:// listen address requires an explicit port: {address!r}.")
        return "tcp", (host, port)
    if scheme == "unix":
        if not hasattr(socket, "AF_UNIX"):
            raise SensorListenError("unix:// listener is not supported on this platform; use tcp:// or npipe://.")
        path = urllib.request.url2pathname(parsed.path)
        if not path:
            raise SensorListenError(f"Empty path in unix:// listen address {address!r}.")
        return "unix", path
    if scheme == "npipe":
        if sys.platform != "win32":
            raise SensorListenError("npipe:// listener is only supported on Windows.")
        if not raw.startswith("npipe:////"):
            raise SensorListenError(f"Windows named pipe must look like npipe:////./pipe/secfoo-sensor, got {address!r}.")
        pipe_path = "\\\\" + raw[len("npipe:////") :].replace("/", "\\")
        return "npipe", pipe_path
    raise SensorListenError(
        f"Unsupported --listen scheme in {address!r}; use unix://, tcp://, or npipe://."
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _gzip_ndjson(lines: list[dict[str, Any]]) -> bytes:
    payload = "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in lines).encode("utf-8")
    return gzip.compress(payload)


def _restrictive_chmod(path: Path, *, directory: bool = False) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            if directory:
                os.chmod(path, 0o700)
            else:
                os.chmod(path, 0o600)


class EventBuffer:
    """Thread-safe bounded coalescer matching #53 replace-by-key running totals."""

    def __init__(
        self,
        *,
        max_sessions: int = MAX_BUFFERED_SESSIONS,
        max_loads: int = MAX_BUFFERED_LOADS,
        max_hits: int = MAX_BUFFERED_HITS,
    ) -> None:
        self._lock = threading.Lock()
        self._max_sessions = max_sessions
        self._max_loads = max_loads
        self._max_hits = max_hits
        self._sessions: dict[str, dict[str, Any]] = {}
        self._loads: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._hits: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.dropped_events = 0

    def add(self, event: dict[str, Any]) -> bool:
        """Merge one validated #53 event into the buffer; returns True if accepted."""
        kind = event.get("type")
        with self._lock:
            if kind == "session":
                sid = str(event["id"])
                if sid not in self._sessions and len(self._sessions) >= self._max_sessions:
                    self.dropped_events += 1
                    return False
                self._sessions[sid] = dict(event)
                return True
            if kind == "load":
                lkey = (
                    str(event["session"]),
                    str(event["ecosystem"]),
                    str(event["package"]),
                    str(event.get("version") or ""),
                )
                if lkey not in self._loads and len(self._loads) >= self._max_loads:
                    self.dropped_events += 1
                    return False
                self._loads[lkey] = dict(event)
                return True
            if kind == "hit":
                hkey = (
                    str(event["session"]),
                    str(event["finding_fingerprint"]),
                    str(event["symbol"]),
                    str(event.get("route") or ""),
                )
                existing = self._hits.get(hkey)
                if existing is None and len(self._hits) >= self._max_hits:
                    self.dropped_events += 1
                    return False
                if existing is None:
                    self._hits[hkey] = dict(event)
                else:
                    merged = dict(existing)
                    merged.update(event)
                    # Probes send running totals; take the higher observed count across retries.
                    merged["count"] = max(int(existing.get("count", 0)), int(event.get("count", 0)))
                    if not event.get("stack_sample") and existing.get("stack_sample"):
                        merged["stack_sample"] = existing["stack_sample"]
                    self._hits[hkey] = merged
                return True
            return False

    def pressure_high(self) -> bool:
        with self._lock:
            return (
                len(self._hits) >= int(self._max_hits * PRESSURE_RATIO)
                or len(self._loads) >= int(self._max_loads * PRESSURE_RATIO)
            )

    def drain(self) -> list[dict[str, Any]]:
        with self._lock:
            if not (self._sessions or self._loads or self._hits):
                return []
            ordered = [
                *self._sessions.values(),
                *self._loads.values(),
                *self._hits.values(),
            ]
            self._sessions.clear()
            self._loads.clear()
            self._hits.clear()
            return ordered

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions) + len(self._loads) + len(self._hits)


class DiskSpool:
    """Bounded FIFO on-disk spool of compressed NDJSON batches."""

    def __init__(self, directory: Path, max_bytes: int = DEFAULT_MAX_SPOOL_BYTES) -> None:
        self.directory = Path(directory)
        self.max_bytes = max(1024, int(max_bytes))
        self._lock = threading.Lock()
        self._seq = 0
        self.dropped_batches = 0
        self.directory.mkdir(parents=True, exist_ok=True)
        _restrictive_chmod(self.directory, directory=True)

    def _files(self) -> list[Path]:
        return sorted(p for p in self.directory.iterdir() if p.is_file() and p.name.endswith(".ndjson.gz"))

    def total_bytes(self) -> int:
        with self._lock:
            return sum(p.stat().st_size for p in self._files())

    def enqueue_gz(self, payload_gz: bytes) -> bool:
        """Write one compressed batch to disk, evicting oldest files FIFO if over cap."""
        if len(payload_gz) > self.max_bytes:
            with self._lock:
                self.dropped_batches += 1
            return False
        with self._lock:
            files = self._files()
            current_bytes = sum(p.stat().st_size for p in files)
            while files and current_bytes + len(payload_gz) > self.max_bytes:
                oldest = files.pop(0)
                with contextlib.suppress(OSError):
                    current_bytes -= oldest.stat().st_size
                    oldest.unlink(missing_ok=True)
                    self.dropped_batches += 1
            self._seq += 1
            name = f"{time.time_ns():020d}-{self._seq:06d}.ndjson.gz"
            dest = self.directory / name
            tmp = self.directory / f".{name}.tmp"
            tmp.write_bytes(payload_gz)
            _restrictive_chmod(tmp)
            os.replace(tmp, dest)
            return True

    def peek(self) -> Path | None:
        with self._lock:
            files = self._files()
            return files[0] if files else None

    def ack(self, path: Path) -> None:
        with self._lock, contextlib.suppress(OSError):
            path.unlink(missing_ok=True)

    def record_dropped_batch(self) -> None:
        with self._lock:
            self.dropped_batches += 1


@dataclass
class ListenerHandle:
    scheme: str
    address: str
    bound_target: Any
    stop_fn: Any


@dataclass
class _DaemonStats:
    started_at: str = field(default_factory=_now_iso)
    last_flush_at: str | None = None
    last_heartbeat_at: str | None = None
    last_watchlist_at: str | None = None
    active_sessions: set[str] = field(default_factory=set)
    forwarded_batches: int = 0


class SensorDaemon:
    """Standalone sensor loop coordinating listeners, aggregation, watchlist sync, spooling, and heartbeats."""

    def __init__(
        self,
        config: SensorConfig,
        *,
        listen: list[str] | None = None,
        flush_interval: float = DEFAULT_FLUSH_SECONDS,
        heartbeat_interval: float = DEFAULT_HEARTBEAT_SECONDS,
        watchlist_interval: float = DEFAULT_WATCHLIST_SECONDS,
        max_spool_bytes: int = DEFAULT_MAX_SPOOL_BYTES,
        spool_dir: Path | None = None,
        watchlist_path: Path | None = None,
        state_file: Path | None = None,
        sensor_key: str | None = None,
        sensor_id: str | None = None,
    ) -> None:
        self.config = config
        self.listen_addresses = list(listen) if listen else [default_listen_address()]
        # Validate all listen addresses eagerly before binding any socket/pipe.
        self._parsed_listens = [parse_listen_address(addr) for addr in self.listen_addresses]
        self.flush_interval = max(0.05, float(flush_interval))
        self.heartbeat_interval = max(0.1, float(heartbeat_interval))
        self.watchlist_interval = max(0.5, float(watchlist_interval))
        self.spool = DiskSpool(spool_dir or DEFAULT_SPOOL_DIR, max_bytes=max_spool_bytes)
        self.watchlist_path = Path(watchlist_path) if watchlist_path else DEFAULT_WATCHLIST_PATH
        self.state_file = Path(state_file) if state_file else DEFAULT_STATE_PATH
        self.sensor_key = (sensor_key or os.environ.get("SECFOO_SENSOR_KEY") or "").strip() or None
        self.sensor_id = sensor_id or f"secfoo-sensor-{os.getpid()}-{secrets.token_hex(4)}"

        self.buffer = EventBuffer()
        self.stats = _DaemonStats()
        self._stop = threading.Event()
        self._listeners: list[ListenerHandle] = []
        self._threads: list[threading.Thread] = []
        self._watchlist_etag: str | None = None
        self._watchlist_version: int | None = None
        self._backoff_seconds = 1.0
        self._next_retry_at = 0.0
        self._state_lock = threading.Lock()

    @property
    def dropped_total(self) -> int:
        return self.buffer.dropped_events + self.spool.dropped_batches

    def bound_addresses(self) -> list[str]:
        out: list[str] = []
        for h in self._listeners:
            if h.scheme == "tcp":
                host, port = h.bound_target
                out.append(f"tcp://{host}:{port}")
            elif h.scheme == "unix":
                out.append(f"unix://{h.bound_target}")
            elif h.scheme == "npipe":
                out.append(h.address)
        return out

    def start_listeners(self) -> list[str]:
        """Bind every configured listener cleanly before starting worker loops."""
        for raw_addr, (scheme, target) in zip(self.listen_addresses, self._parsed_listens):
            if scheme in ("tcp", "unix"):
                handle = self._start_socket_listener(raw_addr, scheme, target)
            elif scheme == "npipe":
                handle = self._start_npipe_listener(raw_addr, target)
            else:  # pragma: no cover -- unreachable after parse_listen_address
                raise SensorListenError(f"Unsupported scheme {scheme!r}")
            self._listeners.append(handle)
        self._write_state(running=True)
        return self.bound_addresses()

    def _start_socket_listener(self, raw_addr: str, scheme: str, target: Any) -> ListenerHandle:
        if scheme == "unix":
            sock_path = Path(target)
            sock_path.parent.mkdir(parents=True, exist_ok=True)
            sock_path.unlink(missing_ok=True)
            family = socket.AF_UNIX
            srv = socket.socket(family, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            _restrictive_chmod(sock_path)
            bound = str(sock_path)
        else:
            host, port = target
            # Intentionally bind loopback-only (::1 or 127.0.0.1); parse_listen_address rejects non-loopback hosts.
            if host == "::1" or ":" in host:
                srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("::1", port))
            else:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", port))
            bound = srv.getsockname()[:2]
        srv.listen(32)
        srv.settimeout(0.2)

        def _accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                t = threading.Thread(
                    target=self._serve_socket_client,
                    args=(conn, scheme),
                    daemon=True,
                )
                t.start()

        thread = threading.Thread(target=_accept_loop, name=f"secfoo-listen-{scheme}", daemon=True)
        thread.start()
        self._threads.append(thread)

        def _stop_sock() -> None:
            with contextlib.suppress(OSError):
                srv.close()
            if scheme == "unix":
                with contextlib.suppress(OSError):
                    Path(bound).unlink(missing_ok=True)

        return ListenerHandle(scheme=scheme, address=raw_addr, bound_target=bound, stop_fn=_stop_sock)

    def _serve_socket_client(self, conn: socket.socket, scheme: str) -> None:
        conn.settimeout(1.0)
        require_auth = scheme == "tcp" and self.sensor_key is not None
        hello_seen = False
        authed = not require_auth
        buf = b""

        def _send_json(obj: dict[str, Any]) -> None:
            with contextlib.suppress(OSError):
                conn.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(65536)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_LINE_BYTES * 8:
                    break
                *lines, buf = buf.split(b"\n")
                for raw in lines:
                    if not raw.strip() or len(raw) > MAX_LINE_BYTES:
                        continue
                    ok, reply, hello_seen, authed = self._process_line(
                        raw.decode("utf-8", errors="replace"),
                        hello_seen=hello_seen,
                        authed=authed,
                        require_auth=require_auth,
                    )
                    if reply is not None:
                        _send_json(reply)
                    if not ok:
                        return
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def _start_npipe_listener(self, raw_addr: str, pipe_name: str) -> ListenerHandle:
        from ctypes import (
            POINTER,
            byref,
            c_void_p,
            create_string_buffer,
            windll,
            wintypes,
        )

        kernel32 = windll.kernel32
        pipe_access_duplex = 0x00000003
        pipe_type_byte = 0x00000000
        pipe_readmode_byte = 0x00000000
        pipe_wait = 0x00000000
        pipe_unlimited_instances = 255
        invalid_handle = c_void_p(-1).value
        error_pipe_connected = 535

        kernel32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        ]
        kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
        kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
        kernel32.ConnectNamedPipe.restype = wintypes.BOOL
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
            POINTER(wintypes.DWORD), wintypes.LPVOID,
        ]
        kernel32.ReadFile.restype = wintypes.BOOL
        kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        def _make_pipe() -> Any:
            return kernel32.CreateNamedPipeW(
                pipe_name,
                pipe_access_duplex,
                pipe_type_byte | pipe_readmode_byte | pipe_wait,
                pipe_unlimited_instances,
                65536,
                65536,
                0,
                None,
            )

        def _serve_pipe_client(handle: Any) -> None:
            hello_seen = False
            buf = b""
            chunk_buf = create_string_buffer(65536)
            read_bytes = wintypes.DWORD(0)
            try:
                while not self._stop.is_set():
                    ok = kernel32.ReadFile(handle, chunk_buf, 65536, byref(read_bytes), None)
                    if not ok or read_bytes.value == 0:
                        break
                    buf += chunk_buf.raw[: read_bytes.value]
                    if len(buf) > MAX_LINE_BYTES * 8:
                        break
                    *lines, buf = buf.split(b"\n")
                    for raw in lines:
                        if not raw.strip() or len(raw) > MAX_LINE_BYTES:
                            continue
                        cont, _reply, hello_seen, _authed = self._process_line(
                            raw.decode("utf-8", errors="replace"),
                            hello_seen=hello_seen,
                            authed=True,
                            require_auth=False,
                        )
                        if not cont:
                            return
            finally:
                kernel32.DisconnectNamedPipe(handle)
                kernel32.CloseHandle(handle)

        # Bind the first instance synchronously so callers know the pipe exists immediately.
        first_handle = _make_pipe()
        if first_handle == invalid_handle:
            raise SensorListenError(f"Failed to create Windows named pipe {pipe_name!r}.")

        def _accept_pipe_loop() -> None:
            next_handle = first_handle
            while not self._stop.is_set():
                h = next_handle
                if h is None:
                    h = _make_pipe()
                next_handle = None
                if h == invalid_handle:
                    time.sleep(0.05)
                    continue
                connected = bool(kernel32.ConnectNamedPipe(h, None))
                if not connected and kernel32.GetLastError() != error_pipe_connected:
                    kernel32.CloseHandle(h)
                    continue
                if self._stop.is_set():
                    kernel32.DisconnectNamedPipe(h)
                    kernel32.CloseHandle(h)
                    break
                t = threading.Thread(target=_serve_pipe_client, args=(h,), daemon=True)
                t.start()

        thread = threading.Thread(target=_accept_pipe_loop, name="secfoo-listen-npipe", daemon=True)
        thread.start()
        self._threads.append(thread)

        def _stop_pipe() -> None:
            # Unblock blocking ConnectNamedPipe cleanly by opening briefly as a client.
            with contextlib.suppress(OSError), open(pipe_name, "wb", buffering=0):
                pass

        return ListenerHandle(scheme="npipe", address=raw_addr, bound_target=pipe_name, stop_fn=_stop_pipe)

    def _process_line(
        self,
        text: str,
        *,
        hello_seen: bool,
        authed: bool,
        require_auth: bool,
    ) -> tuple[bool, dict[str, Any] | None, bool, bool]:
        try:
            msg = json.loads(text)
        except ValueError:
            return True, None, hello_seen, authed
        if not isinstance(msg, dict):
            return True, None, hello_seen, authed

        kind = msg.get("type")
        if kind == "hello":
            try:
                validate_control(msg)
            except ProtocolError:
                return False, None, hello_seen, authed
            welcome: dict[str, Any] = {
                "type": "welcome",
                "protocol": PROTOCOL_VERSION,
                "flush_interval": self.flush_interval,
            }
            if self._watchlist_version is not None:
                welcome["watchlist_version"] = self._watchlist_version
            if self.watchlist_path.exists():
                welcome["watchlist_path"] = str(self.watchlist_path)
            return True, welcome, True, authed

        if not hello_seen:
            return False, None, hello_seen, authed

        if kind == "auth":
            try:
                validate_control(msg)
            except ProtocolError:
                return False, None, hello_seen, authed
            if not self.sensor_key or hmac.compare_digest(str(msg.get("key") or ""), self.sensor_key):
                return True, None, hello_seen, True
            return False, None, hello_seen, False

        if require_auth and not authed:
            return False, None, hello_seen, False

        try:
            clean = validate_event(msg)
        except EvidenceError:
            return True, None, hello_seen, authed

        if clean.get("type") == "session":
            with self._state_lock:
                self.stats.active_sessions.add(str(clean["id"]))
        self.buffer.add(clean)
        slow_reply = {"type": "slow", "sample_every": 4} if self.buffer.pressure_high() else None
        return True, slow_reply, hello_seen, authed

    def _http_post(
        self,
        endpoint: str,
        body: bytes,
        *,
        extra_params: dict[str, str | None] | None = None,
        content_type: str,
        gzipped: bool = False,
    ) -> str:
        """POST to the runtime ingest API and classify result as 'ok', 'retry', or 'permanent'."""
        params: dict[str, str] = {"project": self.config.project}
        for key, value in (extra_params or {}).items():
            if value:
                params[key] = value
        query = urllib.parse.urlencode(params)
        url = f"{self.config.url(endpoint)}?{query}"
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": content_type,
        }
        if gzipped:
            headers["Content-Encoding"] = "gzip"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # nosec B310 -- https/loopback enforced by load_sensor_config
        try:
            with urllib.request.urlopen(req, timeout=DEFAULT_HTTP_TIMEOUT_SECONDS) as resp:  # nosec B310
                resp.read(256)
                return "ok" if 200 <= resp.status < 300 else "retry"
        except urllib.error.HTTPError as err:
            if err.code in _RETRYABLE_HTTP_STATUS_CODES or 500 <= err.code < 600:
                return "retry"
            logger.warning("Dropping sensor %s batch after permanent HTTP %d response", endpoint, err.code)
            return "permanent"
        except (urllib.error.URLError, OSError):
            return "retry"

    def poll_watchlist_once(self) -> bool:
        """Fetch /api/runtime/v1/watchlist using ETag caching and update SECFOO_WATCHLIST file cleanly."""
        query = urllib.parse.urlencode({"project": self.config.project})
        url = f"{self.config.url('watchlist')}?{query}"
        headers = {"Authorization": f"Bearer {self.config.api_key}"}
        if self._watchlist_etag:
            headers["If-None-Match"] = self._watchlist_etag
        req = urllib.request.Request(url, headers=headers, method="GET")  # nosec B310 -- https/loopback enforced by load_sensor_config
        try:
            with urllib.request.urlopen(req, timeout=DEFAULT_HTTP_TIMEOUT_SECONDS) as resp:  # nosec B310
                raw = resp.read()
                etag = resp.headers.get("ETag")
        except urllib.error.HTTPError as err:
            if err.code == 304:
                self.stats.last_watchlist_at = _now_iso()
                return True
            return False
        except OSError:
            return False

        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            return False
        self.watchlist_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.watchlist_path.with_suffix(".tmp")
        tmp.write_bytes(raw)
        _restrictive_chmod(tmp)
        os.replace(tmp, self.watchlist_path)
        self._watchlist_etag = etag
        if isinstance(doc, dict) and isinstance(doc.get("version"), int):
            self._watchlist_version = doc["version"]
        self.stats.last_watchlist_at = _now_iso()
        return True

    def _push_events_gz(self, payload_gz: bytes) -> str:
        return self._http_post(
            "events",
            payload_gz,
            extra_params={"app": self.config.app, "env": self.config.env},
            content_type="application/x-ndjson",
            gzipped=True,
        )

    def flush_once(self) -> bool:
        """Drain memory buffer and spool oldest-first cleanly; returns True if online/drained."""
        now = time.monotonic()
        pending = self.buffer.drain()
        if pending:
            gz = _gzip_ndjson(pending)
            # Respect backoff / existing queued backlog order by spooling first if already backed off.
            if self.spool.peek() is not None or now < self._next_retry_at:
                self.spool.enqueue_gz(gz)
            else:
                status = self._push_events_gz(gz)
                if status == "ok":
                    self._backoff_seconds = 1.0
                    self._next_retry_at = 0.0
                    self.stats.forwarded_batches += 1
                    self.stats.last_flush_at = _now_iso()
                elif status == "permanent":
                    self.spool.record_dropped_batch()
                else:
                    self.spool.enqueue_gz(gz)
                    self._record_backoff()
                    self._write_state(running=True)
                    return False

        # Drain any spooled batches oldest-first when retry window allows.
        if now >= self._next_retry_at:
            while (batch := self.spool.peek()) is not None:
                try:
                    data = batch.read_bytes()
                except OSError:
                    self.spool.ack(batch)
                    continue
                status = self._push_events_gz(data)
                if status == "ok":
                    self.spool.ack(batch)
                    self._backoff_seconds = 1.0
                    self._next_retry_at = 0.0
                    self.stats.forwarded_batches += 1
                    self.stats.last_flush_at = _now_iso()
                elif status == "permanent":
                    self.spool.ack(batch)
                    self.spool.record_dropped_batch()
                else:
                    self._record_backoff()
                    self._write_state(running=True)
                    return False
        self._write_state(running=True)
        return True

    def _record_backoff(self) -> None:
        self._next_retry_at = time.monotonic() + self._backoff_seconds
        self._backoff_seconds = min(self._backoff_seconds * 2.0, DEFAULT_MAX_BACKOFF_SECONDS)

    def heartbeat_once(self) -> bool:
        with self._state_lock:
            instances = max(1, len(self.stats.active_sessions))
        payload = json.dumps(
            {
                "sensor_id": self.sensor_id,
                "version": __version__,
                "app": self.config.app,
                "env": self.config.env,
                "instances": instances,
                "dropped": self.dropped_total,
            }
        ).encode("utf-8")
        ok = self._http_post("heartbeat", payload, content_type="application/json") == "ok"
        if ok:
            self.stats.last_heartbeat_at = _now_iso()
        self._write_state(running=True)
        return ok

    def _write_state(self, *, running: bool) -> None:
        doc = {
            "status": "running" if running else "stopped",
            "pid": os.getpid(),
            "sensor_id": self.sensor_id,
            "server": self.config.server,
            "project": self.config.project,
            "app": self.config.app,
            "env": self.config.env,
            "listen": self.bound_addresses() or self.listen_addresses,
            "watchlist_path": str(self.watchlist_path),
            "spool_dir": str(self.spool.directory),
            "spool_bytes": self.spool.total_bytes(),
            "dropped_total": self.dropped_total,
            "forwarded_batches": self.stats.forwarded_batches,
            "started_at": self.stats.started_at,
            "last_flush_at": self.stats.last_flush_at,
            "last_heartbeat_at": self.stats.last_heartbeat_at,
            "last_watchlist_at": self.stats.last_watchlist_at,
            "updated_at": _now_iso(),
        }
        with contextlib.suppress(OSError):
            write_private_text(self.state_file, json.dumps(doc, indent=2) + "\n")

    def run_forever(self, *, install_signals: bool = True) -> None:
        """Start listeners and run periodic watchlist, flush, and heartbeat loops until stopped."""
        if install_signals and threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(ValueError, OSError):
                    signal.signal(sig, lambda _s, _f: self.stop())

        if not self._listeners:
            self.start_listeners()

        next_watchlist = 0.0
        next_flush = time.monotonic() + self.flush_interval
        next_hb = 0.0
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                if now >= next_watchlist:
                    self.poll_watchlist_once()
                    next_watchlist = now + self.watchlist_interval
                if now >= next_hb:
                    self.heartbeat_once()
                    next_hb = now + self.heartbeat_interval
                if now >= next_flush or len(self.buffer) >= int(MAX_BUFFERED_HITS * PRESSURE_RATIO):
                    self.flush_once()
                    next_flush = now + self.flush_interval
                wake = min(next_watchlist, next_hb, next_flush) - time.monotonic()
                self._stop.wait(timeout=max(0.05, min(0.5, wake)))
        finally:
            self.flush_once()
            for handle in self._listeners:
                handle.stop_fn()
            self._write_state(running=False)

    def stop(self) -> None:
        self._stop.set()


def run_daemon_from_env(**kwargs: Any) -> int:
    """Entry point used by `secfoo sensor run`."""
    try:
        config = load_sensor_config()
    except SensorConfigError as exc:
        logger.error("%s", exc)
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    daemon = SensorDaemon(config, **kwargs)
    daemon.start_listeners()
    daemon.run_forever()
    return 0
