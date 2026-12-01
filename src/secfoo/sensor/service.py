"""Service registration and status inspection for `secfoo sensor` (#67)."""

from __future__ import annotations

import contextlib
import json
import os
import plistlib
import shlex
import subprocess  # nosec B404 -- fixed service-manager commands without shell=True
import sys
from pathlib import Path
from typing import Any

from secfoo.config import STORE_DIR, write_private_text
from secfoo.sensor.daemon import DEFAULT_STATE_PATH


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        process_query_limited = 0x1000
        handle = kernel32.OpenProcess(process_query_limited, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == 259  # STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def inspect_sensor_status(state_file: Path | None = None) -> dict[str, Any]:
    """Read sensor liveness state file and verify process liveness for probes."""
    target = state_file or DEFAULT_STATE_PATH
    if not target.is_file():
        return {"running": False, "reason": f"No sensor state file found at {target}."}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"running": False, "reason": f"Unreadable sensor state file: {exc}"}
    pid = int(data.get("pid") or 0)
    alive = data.get("status") == "running" and _pid_alive(pid)
    return {
        "running": alive,
        "status": "running" if alive else "stopped",
        **{k: v for k, v in data.items() if k != "status"},
    }


def detect_service_platform(platform: str | None = None) -> str:
    if platform:
        normalized = platform.strip().lower()
        if normalized in {"systemd", "launchd", "windows"}:
            return normalized
        raise ValueError(f"Unsupported service platform {platform!r}; choose systemd, launchd, or windows.")
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "launchd"
    return "systemd"


def render_systemd_unit(
    *,
    python_exe: str,
    env_file: Path | None = None,
    listen: str | None = None,
) -> str:
    cmd = f"{shlex.quote(python_exe)} -m secfoo.cli sensor run"
    if listen:
        cmd += f" --listen {shlex.quote(listen)}"
    env_line = f"EnvironmentFile={env_file}\n" if env_file else ""
    return (
        "[Unit]\n"
        "Description=Secfoo Runtime Sensor\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"{env_line}"
        f"ExecStart={cmd}\n"
        "Restart=always\n"
        "RestartSec=5\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def render_launchd_plist(
    *,
    python_exe: str,
    listen: str | None = None,
    log_dir: Path = STORE_DIR,
) -> bytes:
    args = [python_exe, "-m", "secfoo.cli", "sensor", "run"]
    if listen:
        args.extend(["--listen", listen])
    payload = {
        "Label": "com.secfoo.sensor",
        "ProgramArguments": args,
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(log_dir / "sensor.out.log"),
        "StandardErrorPath": str(log_dir / "sensor.err.log"),
    }
    return plistlib.dumps(payload)


def windows_sc_create_argv(*, python_exe: str, listen: str | None = None) -> list[str]:
    bin_path = f'"{python_exe}" -m secfoo.cli sensor run'
    if listen:
        bin_path += f' --listen "{listen}"'
    return [
        "sc.exe",
        "create",
        "secfoo-sensor",
        f"binPath= {bin_path}",
        "start= auto",
        "DisplayName= Secfoo Runtime Sensor",
    ]


def install_service(
    *,
    platform: str | None = None,
    env_file: Path | None = None,
    listen: str | None = None,
    dry_run: bool = False,
    systemd_dir: Path | None = None,
    launchd_dir: Path | None = None,
) -> dict[str, Any]:
    """Install OS service definition for `secfoo sensor` cleanly (opt-in only)."""
    target = detect_service_platform(platform)
    py = sys.executable

    if target == "systemd":
        dest_dir = systemd_dir or (Path.home() / ".config" / "systemd" / "user")
        dest_dir.mkdir(parents=True, exist_ok=True)
        unit_path = dest_dir / "secfoo-sensor.service"
        unit_text = render_systemd_unit(python_exe=py, env_file=env_file, listen=listen)
        if not dry_run:
            write_private_text(unit_path, unit_text)
        return {
            "platform": "systemd",
            "unit_path": str(unit_path),
            "content": unit_text,
            "enable_command": ["systemctl", "--user", "enable", "--now", "secfoo-sensor.service"],
            "installed": not dry_run,
        }

    if target == "launchd":
        dest_dir = launchd_dir or (Path.home() / "Library" / "LaunchAgents")
        dest_dir.mkdir(parents=True, exist_ok=True)
        plist_path = dest_dir / "com.secfoo.sensor.plist"
        plist_bytes = render_launchd_plist(python_exe=py, listen=listen)
        if not dry_run:
            plist_path.write_bytes(plist_bytes)
        return {
            "platform": "launchd",
            "plist_path": str(plist_path),
            "load_command": ["launchctl", "load", "-w", str(plist_path)],
            "installed": not dry_run,
        }

    argv = windows_sc_create_argv(python_exe=py, listen=listen)
    if not dry_run:
        res = subprocess.run(argv, capture_output=True, text=True, check=False)  # nosec B603 -- fixed sc.exe command
        return {
            "platform": "windows",
            "command": argv,
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "installed": res.returncode == 0,
        }
    return {"platform": "windows", "command": argv, "installed": False, "dry_run": True}


def uninstall_service(
    *,
    platform: str | None = None,
    dry_run: bool = False,
    systemd_dir: Path | None = None,
    launchd_dir: Path | None = None,
) -> dict[str, Any]:
    target = detect_service_platform(platform)
    if target == "systemd":
        unit_path = (systemd_dir or (Path.home() / ".config" / "systemd" / "user")) / "secfoo-sensor.service"
        if not dry_run:
            with contextlib.suppress(OSError):
                unit_path.unlink(missing_ok=True)
        return {"platform": "systemd", "unit_path": str(unit_path), "removed": not dry_run}

    if target == "launchd":
        plist_path = (launchd_dir or (Path.home() / "Library" / "LaunchAgents")) / "com.secfoo.sensor.plist"
        if not dry_run:
            with contextlib.suppress(OSError):
                plist_path.unlink(missing_ok=True)
        return {"platform": "launchd", "plist_path": str(plist_path), "removed": not dry_run}

    argv = ["sc.exe", "delete", "secfoo-sensor"]
    if not dry_run:
        res = subprocess.run(argv, capture_output=True, text=True, check=False)  # nosec B603 -- fixed sc.exe delete
        return {"platform": "windows", "command": argv, "returncode": res.returncode, "removed": res.returncode == 0}
    return {"platform": "windows", "command": argv, "removed": False, "dry_run": True}
