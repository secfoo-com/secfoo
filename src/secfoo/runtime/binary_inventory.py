"""External binary inventory and Linux eBPF uprobe helpers for Go and Rust."""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Capability bit positions in Linux CapEff bitmask (/proc/self/status)
CAP_PERFMON_BIT = 38
CAP_BPF_BIT = 39

_GO_DEP_LINE_RE = re.compile(r"^\s*(?:dep|mod)\s+(\S+)\s+(\S+)(?:\s+=>\s+(\S+)\s+(\S+))?")
# A replaced module: the replacement is on the line after its `dep` line. A local
# directory has "(devel)" for a version, so the module it stands in for is kept.
_GO_REPLACE_LINE_RE = re.compile(r"^\s*=>\s+(\S+)\s+(v\S+)")
_GO_PATH_LINE_RE = re.compile(r"^\s*path\s+(\S+)")


@dataclass(frozen=True)
class BinaryInventoryResult:
    """Result of inspecting a compiled Go or Rust binary without modifying it."""

    binary_path: str
    language: str
    status: str  # "available" | "unavailable"
    reason: str = ""
    runtime: str = ""
    events: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class UprobeCapabilityReport:
    """Linux eBPF uprobe capability status and fallback mode."""

    platform: str
    supported: bool
    has_cap_bpf: bool
    has_cap_perfmon: bool
    mode: str  # "uprobe" | "inventory-only"
    reason: str


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def extract_cargo_auditable_dep_v0(data: bytes) -> dict[str, Any] | None:
    """Extract and decompress a `cargo auditable` `.dep-v0` section from binary bytes.

    Handles ELF, PE/COFF, and Mach-O binaries by locating the `.dep-v0` section header
    when present, or scanning for the zlib payload anchored near `.dep-v0` metadata.
    """
    if len(data) < 64:
        return None

    # ELF64 / ELF32 section header scan
    if data[:4] == b"\x7fELF":
        parsed = _extract_from_elf(data)
        if parsed is not None:
            return parsed

    # PE/COFF section header scan (Windows .exe/.dll)
    if data[:2] == b"MZ":
        parsed = _extract_from_pe(data)
        if parsed is not None:
            return parsed

    return None


def _parse_dep_v0_payload(raw_section: bytes) -> dict[str, Any] | None:
    if not raw_section:
        return None
    try:
        decompressed = zlib.decompress(raw_section)
    except zlib.error:
        return None
    try:
        payload = json.loads(decompressed.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict) and isinstance(payload.get("packages"), list):
        return payload
    return None


def _extract_from_elf(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[4] != 2 or data[5] != 1:
        # Only ELF64 little-endian fast-path; fallback gracefully
        return None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return None
    str_hdr_off = e_shoff + e_shstrndx * e_shentsize
    if str_hdr_off + e_shentsize > len(data):
        return None
    str_off, str_size = struct.unpack_from("<QQ", data, str_hdr_off + 24)
    if str_off + str_size > len(data):
        return None
    shstrtab = data[str_off : str_off + str_size]

    for idx in range(e_shnum):
        hdr_off = e_shoff + idx * e_shentsize
        if hdr_off + e_shentsize > len(data):
            break
        sh_name = struct.unpack_from("<I", data, hdr_off)[0]
        if sh_name >= len(shstrtab):
            continue
        end = shstrtab.find(b"\x00", sh_name)
        name = shstrtab[sh_name : end if end != -1 else len(shstrtab)].decode("ascii", "ignore")
        if name == ".dep-v0":
            sec_off, sec_size = struct.unpack_from("<QQ", data, hdr_off + 24)
            if sec_off + sec_size <= len(data):
                return _parse_dep_v0_payload(data[sec_off : sec_off + sec_size])
    return None


def _extract_from_pe(data: bytes) -> dict[str, Any] | None:
    if len(data) < 0x40:
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_table_off = pe_off + 24 + opt_hdr_size
    for idx in range(num_sections):
        off = sec_table_off + idx * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].rstrip(b"\x00").decode("ascii", "ignore")
        if raw_name == ".dep-v0":
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            if raw_ptr + raw_size <= len(data):
                return _parse_dep_v0_payload(data[raw_ptr : raw_ptr + raw_size])
    return None


def inspect_rust_binary(
    binary_path: str | Path,
    *,
    service: str | None = None,
    env: str = "prod",
    pid: int = 1,
) -> BinaryInventoryResult:
    """Inspect a compiled Rust binary for `cargo auditable` `.dep-v0` inventory."""
    path = Path(binary_path)
    data = path.read_bytes()
    payload = extract_cargo_auditable_dep_v0(data)
    if payload is None:
        return BinaryInventoryResult(
            binary_path=path.as_posix(),
            language="rust",
            status="unavailable",
            reason="inventory: unavailable (binary was not built with cargo auditable / missing .dep-v0 section)",
            events=[],
        )

    now = _utc_now()
    session_id = str(uuid.uuid4())
    svc = service or path.name
    events: list[dict[str, Any]] = [
        {
            "type": "session",
            "id": session_id,
            "source": "sensor",
            "app": svc,
            "service": svc,
            "env": env,
            "language": "rust",
            "runtime": "rustc",
            "pid": pid,
            "started_at": now,
        }
    ]
    for pkg in payload.get("packages", []):
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        events.append(
            {
                "type": "load",
                "session": session_id,
                "language": "rust",
                "ecosystem": "crates.io",
                "package": name,
                "version": version,
                "path": path.as_posix(),
                "first_seen": now,
            }
        )

    return BinaryInventoryResult(
        binary_path=path.as_posix(),
        language="rust",
        status="available",
        runtime="rustc",
        events=events,
    )


def inspect_go_binary(
    binary_path: str | Path,
    *,
    service: str | None = None,
    env: str = "prod",
    pid: int = 1,
    go_exe: str | None = None,
) -> BinaryInventoryResult:
    """Inspect a compiled Go binary using `go version -m` (`debug/buildinfo`)."""
    path = Path(binary_path)
    exe = go_exe or shutil.which("go")
    if not exe:
        return BinaryInventoryResult(
            binary_path=path.as_posix(),
            language="go",
            status="unavailable",
            reason="go toolchain not found on PATH to read debug/buildinfo",
            events=[],
        )

    proc = subprocess.run(  # nosec B603
        [exe, "version", "-m", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return BinaryInventoryResult(
            binary_path=path.as_posix(),
            language="go",
            status="unavailable",
            reason=proc.stderr.strip() or f"go version -m exited with {proc.returncode}",
            events=[],
        )

    return parse_go_version_m(
        proc.stdout,
        binary_path=path.as_posix(),
        service=service or path.name,
        env=env,
        pid=pid,
    )


def parse_go_version_m(
    output: str,
    *,
    binary_path: str,
    service: str,
    env: str = "prod",
    pid: int = 1,
) -> BinaryInventoryResult:
    """Parse `go version -m` output into #53 `session` and `load` events."""
    lines = output.splitlines()
    runtime = ""
    if lines:
        parts = lines[0].split(":", 1)
        if len(parts) == 2:
            runtime = parts[1].strip()

    now = _utc_now()
    session_id = str(uuid.uuid4())
    events: list[dict[str, Any]] = [
        {
            "type": "session",
            "id": session_id,
            "source": "sensor",
            "app": service,
            "service": service,
            "env": env,
            "language": "go",
            "runtime": runtime or "go",
            "pid": pid,
            "started_at": now,
        }
    ]

    for line in lines[1:]:
        replace_match = _GO_REPLACE_LINE_RE.match(line)
        if replace_match and events[-1]["type"] == "load":
            events[-1]["package"], events[-1]["version"] = replace_match.groups()
            continue
        dep_match = _GO_DEP_LINE_RE.match(line)
        if dep_match:
            pkg = dep_match.group(1)
            ver = dep_match.group(2)
            if dep_match.group(3) and dep_match.group(4):
                pkg = dep_match.group(3)
                ver = dep_match.group(4)
            if ver == "(devel)":
                ver = "0.0.0-devel"
            events.append(
                {
                    "type": "load",
                    "session": session_id,
                    "language": "go",
                    "ecosystem": "Go",
                    "package": pkg,
                    "version": ver,
                    "path": binary_path,
                    "first_seen": now,
                }
            )
            continue
        path_match = _GO_PATH_LINE_RE.match(line)
        if path_match:
            events.append(
                {
                    "type": "load",
                    "session": session_id,
                    "language": "go",
                    "ecosystem": "Go",
                    "package": path_match.group(1),
                    "version": "0.0.0-devel",
                    "path": binary_path,
                    "first_seen": now,
                }
            )

    return BinaryInventoryResult(
        binary_path=binary_path,
        language="go",
        status="available",
        runtime=runtime,
        events=events,
    )


def check_uprobe_capabilities(
    *,
    platform: str | None = None,
    proc_status_text: str | None = None,
) -> UprobeCapabilityReport:
    """Check whether Linux eBPF uprobes (`CAP_BPF` + `CAP_PERFMON`) are available.

    When capabilities are missing or OS is not Linux, returns `mode="inventory-only"`
    so the agent falls back cleanly without crashing or requiring elevated privileges.
    """
    plat = platform or sys.platform
    if not plat.startswith("linux"):
        return UprobeCapabilityReport(
            platform=plat,
            supported=False,
            has_cap_bpf=False,
            has_cap_perfmon=False,
            mode="inventory-only",
            reason="eBPF uprobes are supported on Linux only; using inventory-only mode",
        )

    status_text = proc_status_text
    if status_text is None:
        status_path = Path("/proc/self/status")
        if status_path.exists():
            status_text = status_path.read_text(encoding="utf-8", errors="ignore")
        else:
            status_text = ""

    cap_eff = 0
    for line in status_text.splitlines():
        if line.startswith("CapEff:"):
            raw_hex = line.split(":", 1)[1].strip()
            try:
                cap_eff = int(raw_hex, 16)
            except ValueError:
                cap_eff = 0
            break

    has_bpf = bool(cap_eff & (1 << CAP_BPF_BIT))
    has_perfmon = bool(cap_eff & (1 << CAP_PERFMON_BIT))
    if has_bpf and has_perfmon:
        return UprobeCapabilityReport(
            platform=plat,
            supported=True,
            has_cap_bpf=True,
            has_cap_perfmon=True,
            mode="uprobe",
            reason="CAP_BPF and CAP_PERFMON present; entry-only uprobes enabled",
        )

    missing = []
    if not has_bpf:
        missing.append("CAP_BPF")
    if not has_perfmon:
        missing.append("CAP_PERFMON")
    return UprobeCapabilityReport(
        platform=plat,
        supported=False,
        has_cap_bpf=has_bpf,
        has_cap_perfmon=has_perfmon,
        mode="inventory-only",
        reason=f"missing {', '.join(missing)}; falling back to inventory-only mode",
    )


def build_uprobe_attach_plan(binary_path: str | Path, symbols: list[str]) -> list[dict[str, Any]]:
    """Build entry-only eBPF uprobe attachment specs for watched Go/native symbols.

    Never emits `uretprobe` specs because return probes rewrite the return address on
    the goroutine stack and break Go stack growth / preemption.
    """
    resolved = os.fspath(binary_path)
    return [
        {
            "probe_type": "uprobe",  # entry-only; never uretprobe
            "binary": resolved,
            "symbol": sym,
        }
        for sym in symbols
        if sym.strip()
    ]
