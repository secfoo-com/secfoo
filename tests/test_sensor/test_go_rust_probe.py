"""Tests for Go/Rust runtime probe, external binary inventory, and uprobe fallback (#76)."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from secfoo.runtime.binary_inventory import (
    CAP_BPF_BIT,
    CAP_PERFMON_BIT,
    build_uprobe_attach_plan,
    check_uprobe_capabilities,
    inspect_go_binary,
    inspect_rust_binary,
    parse_go_version_m,
)
from secfoo.runtime.conformance.kit import run_kit
from secfoo.runtime.evidence import ingest_events

REPO_ROOT = Path(__file__).resolve().parents[2]
PROBE_GO_DIR = REPO_ROOT / "go" / "secfoo-probe-go"
BIN_INVENTORY_DIR = REPO_ROOT / "go" / "cmd" / "secfoo-bin-inventory"
CONFORMANCE_APP_DIR = REPO_ROOT / "go" / "examples" / "conformance-app"
NOCHANGE_APP_DIR = REPO_ROOT / "go" / "examples" / "nochange-app"


def _find_go() -> str | None:
    found = shutil.which("go")
    if found:
        return found
    candidate = Path("C:/Users/sanja/.go/bin/go.exe")
    if candidate.exists():
        return str(candidate)
    return None


GO_EXE = _find_go()


def _make_elf64_with_dep_v0(packages: list[dict[str, str]]) -> bytes:
    """Build a minimal valid ELF64 binary containing a `.dep-v0` zlib-JSON section."""
    payload = zlib.compress(json.dumps({"packages": packages}).encode("utf-8"))
    shstrtab = b"\x00.shstrtab\x00.dep-v0\x00"

    # ELF64 header = 64 bytes, section headers at end
    ehdr_size = 64
    shstr_off = ehdr_size
    dep_off = shstr_off + len(shstrtab)
    shoff = dep_off + len(payload)

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 0x3E, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1)

    # 3 section headers: null (0), .shstrtab (1), .dep-v0 (2)
    sh_null = b"\x00" * 64
    sh_shstr = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_dep = struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, dep_off, len(payload), 0, 0, 1, 0)
    return bytes(ehdr) + shstrtab + payload + sh_null + sh_shstr + sh_dep


@pytest.mark.skipif(GO_EXE is None, reason="Go toolchain not installed")
def test_go_probe_unit_tests_pass() -> None:
    assert GO_EXE is not None
    proc = subprocess.run(
        [GO_EXE, "test", "-v", "./..."],
        cwd=PROBE_GO_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"go test failed:\n{proc.stdout}\n{proc.stderr}"


@pytest.mark.skipif(GO_EXE is None, reason="Go toolchain not installed")
def test_go_probe_passes_conformance_kit(tmp_path: Path) -> None:
    assert GO_EXE is not None
    exe_name = "conformance-app.exe" if sys.platform.startswith("win") else "conformance-app"
    bin_path = tmp_path / exe_name
    build = subprocess.run(
        [GO_EXE, "build", "-o", str(bin_path), "."],
        cwd=CONFORMANCE_APP_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr

    results = run_kit(
        [str(bin_path)],
        symbol="golang.org/x/net/html.Parse",
        ecosystem="Go",
        max_call_overhead_us=50.0,
        loop_calls=200000,
    )
    failed = [r for r in results if not r.passed]
    assert not failed, f"Conformance failures: {[(r.name, r.detail) for r in failed]}"


@pytest.mark.skipif(GO_EXE is None, reason="Go toolchain not installed")
def test_zero_change_go_binary_inventory_and_sqlite_ingest(tmp_path: Path) -> None:
    assert GO_EXE is not None
    suffix = ".exe" if sys.platform.startswith("win") else ""
    sample_bin = tmp_path / f"nochange-app{suffix}"
    inv_bin = tmp_path / f"secfoo-bin-inventory{suffix}"

    assert (
        subprocess.run(
            [GO_EXE, "build", "-o", str(sample_bin), "."],
            cwd=NOCHANGE_APP_DIR,
            capture_output=True,
            text=True,
            check=False,
        ).returncode
        == 0
    )
    assert (
        subprocess.run(
            [GO_EXE, "build", "-o", str(inv_bin), "."],
            cwd=BIN_INVENTORY_DIR,
            capture_output=True,
            text=True,
            check=False,
        ).returncode
        == 0
    )

    # 1) Go binary inventory via secfoo-bin-inventory CLI
    proc = subprocess.run(
        [str(inv_bin), "--service", "nochange-svc", "--env", "prod", str(sample_bin)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    events = [json.loads(line) for line in lines]
    assert any(e["type"] == "session" and e["language"] == "go" for e in events)
    assert any(
        e["type"] == "load"
        and e["ecosystem"] == "Go"
        and e["package"] == "example.com/nochange-go-service"
        for e in events
    )

    # 2) Python inspect_go_binary + #53 SQLite ingest
    res = inspect_go_binary(sample_bin, service="nochange-svc", go_exe=GO_EXE)
    assert res.status == "available"
    from secfoo.storage.repository import RunRepository

    with RunRepository(tmp_path / "secfoo.db") as repo:
        pid = repo.upsert_project("https://github.com/acme/go-svc", "go-svc", "github")
        run_uuid = repo.create_run(
            project_id=pid,
            skill_id="sca-reachability",
            skill_name="SCA",
            agent_id="claude",
            confluence_urls=[],
        )
        run_id = repo.get_run(run_uuid).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="golang.org/x/net/html.Parse",
            run_id=run_id,
            current_ref="G1",
            package="golang.org/x/net",
            severity="high",
            version="0.23.0",
            ecosystem="Go",
            reachability="Not reachable",
        )
        report = ingest_events(repo.connection, pid, [json.dumps(e) for e in res.events])
        assert report.stored >= 2
        assert not report.skipped

        # 3) Built conformance app also emits sanitized route/auth when SECFOO_SENSOR=1
        conf_bin = tmp_path / f"conformance-app{suffix}"
        assert (
            subprocess.run(
                [GO_EXE, "build", "-o", str(conf_bin), "."],
                cwd=CONFORMANCE_APP_DIR,
                capture_output=True,
                text=True,
                check=False,
            ).returncode
            == 0
        )
        ev_out = tmp_path / "req-events.ndjson"
        env = os.environ.copy()
        env.update(
            {
                "SECFOO_SENSOR": "1",
                "SECFOO_EVENTS_OUT": str(ev_out),
                "SECFOO_WATCH": "golang.org/x/net/html.Parse",
            }
        )
        req_proc = subprocess.run(
            [str(conf_bin), "request"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert req_proc.returncode == 0, req_proc.stderr
        req_lines = [
            line
            for line in ev_out.read_text(encoding="utf-8").splitlines()
            if json.loads(line).get("type") in {"session", "load", "hit"}
        ]
        req_report = ingest_events(repo.connection, pid, req_lines)
        assert not req_report.skipped
        hits = [json.loads(l) for l in req_lines if json.loads(l)["type"] == "hit"]
        assert hits and hits[0]["route"] == "GET /users/{id}" and hits[0]["authenticated"] is True


def test_go_version_m_reports_the_module_a_replace_directive_built() -> None:
    output = (
        "/srv/api: go1.27.5\n"
        "\tpath\texample.com/api\n"
        "\tmod\texample.com/api\t(devel)\t\n"
        "\tdep\tgolang.org/x/net\tv0.6.0\n"
        "\t=>\tgolang.org/x/net\tv0.23.0\th1:7EYJ93RZ9vYSZAIb2x3lnuvqO5zneoD6IvWjuhfxjTs=\n"
        "\tdep\texample.com/auth\tv1.2.0\n"
        "\t=>\t./auth\t(devel)\t\n"
        "\tdep\tgolang.org/x/text\tv0.14.0\th1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\n"
    )

    events = parse_go_version_m(output, binary_path="/srv/api", service="api").events

    assert [(e["package"], e["version"]) for e in events if e["type"] == "load"][2:] == [
        ("golang.org/x/net", "v0.23.0"),
        ("example.com/auth", "v1.2.0"),  # a local directory has no version of its own
        ("golang.org/x/text", "v0.14.0"),
    ]


def test_rust_cargo_auditable_and_unavailable_fallback(tmp_path: Path) -> None:
    auditable_bin = tmp_path / "rust-auditable"
    auditable_bin.write_bytes(
        _make_elf64_with_dep_v0(
            [
                {"name": "hyper", "version": "1.4.1"},
                {"name": "tokio", "version": "1.39.2"},
            ]
        )
    )
    res = inspect_rust_binary(auditable_bin, service="rust-api")
    assert res.status == "available"
    assert res.language == "rust"
    loads = [e for e in res.events if e["type"] == "load"]
    assert {(e["package"], e["version"], e["ecosystem"]) for e in loads} == {
        ("hyper", "1.4.1", "crates.io"),
        ("tokio", "1.39.2", "crates.io"),
    }

    plain_bin = tmp_path / "rust-plain"
    plain_bin.write_bytes(b"\x7fELF" + b"\x00" * 128)
    missing = inspect_rust_binary(plain_bin)
    assert missing.status == "unavailable"
    assert "inventory: unavailable" in missing.reason


def test_linux_uprobe_capabilities_and_entry_only_plan() -> None:
    # Missing caps -> inventory-only fallback
    no_caps = check_uprobe_capabilities(
        platform="linux",
        proc_status_text="Name:\tsecfoo\nCapEff:\t0000000000000000\n",
    )
    assert no_caps.supported is False
    assert no_caps.mode == "inventory-only"
    assert "CAP_BPF" in no_caps.reason and "CAP_PERFMON" in no_caps.reason

    # Both CAP_BPF + CAP_PERFMON present -> uprobe enabled
    mask = (1 << CAP_BPF_BIT) | (1 << CAP_PERFMON_BIT)
    with_caps = check_uprobe_capabilities(
        platform="linux",
        proc_status_text=f"Name:\tsecfoo\nCapEff:\t{mask:016x}\n",
    )
    assert with_caps.supported is True
    assert with_caps.mode == "uprobe"

    # Non-Linux -> inventory-only fallback
    win_report = check_uprobe_capabilities(platform="win32")
    assert win_report.mode == "inventory-only"

    # Entry-only uprobes (never uretprobe)
    plan = build_uprobe_attach_plan("/usr/local/bin/svc", ["golang.org/x/net/html.Parse"])
    assert plan == [
        {
            "probe_type": "uprobe",
            "binary": "/usr/local/bin/svc",
            "symbol": "golang.org/x/net/html.Parse",
        }
    ]
