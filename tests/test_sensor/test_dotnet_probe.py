"""#75: .NET runtime probe (DOTNET_STARTUP_HOOKS + CLR profiler) tests and #73 conformance."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 -- runs dotnet build and #73 conformance kit
from pathlib import Path

import pytest

from secfoo.runtime.conformance.kit import run_kit
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository

ROOT = Path(__file__).resolve().parents[2]
DOTNET_DIR = ROOT / "dotnet"
PROBE_PROJ = DOTNET_DIR / "Secfoo.Probe" / "Secfoo.Probe.csproj"
SAMPLE_PROJ = DOTNET_DIR / "examples" / "AspNetSample" / "AspNetSample.csproj"


def _find_dotnet() -> str | None:
    override = os.environ.get("SECFOO_DOTNET_BIN")
    if override and Path(override).is_file():
        return override
    return shutil.which("dotnet")


DOTNET_BIN = _find_dotnet()
requires_dotnet = pytest.mark.skipif(not DOTNET_BIN, reason="dotnet SDK not installed on PATH")


@pytest.fixture(scope="module")
def built_dotnet_artifacts() -> tuple[Path, Path]:
    if not DOTNET_BIN:
        pytest.skip("dotnet not installed")
    for proj in (PROBE_PROJ, SAMPLE_PROJ):
        proc = subprocess.run(  # nosec B603
            [DOTNET_BIN, "build", str(proj), "-c", "Release", "--nologo", "-v", "q"],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    probe_dll = PROBE_PROJ.parent / "bin" / "Release" / "net8.0" / "Secfoo.Probe.dll"
    sample_dll = SAMPLE_PROJ.parent / "bin" / "Release" / "net8.0" / "AspNetSample.dll"
    assert probe_dll.is_file() and sample_dll.is_file()
    return probe_dll, sample_dll


@requires_dotnet
def test_aspnet_sample_passes_conformance_kit(built_dotnet_artifacts: tuple[Path, Path], monkeypatch):
    probe_dll, sample_dll = built_dotnet_artifacts
    monkeypatch.setenv("DOTNET_STARTUP_HOOKS", str(probe_dll))
    cmd = [DOTNET_BIN, str(sample_dll)]
    results = run_kit(
        cmd,
        symbol="AspNetSample.Vulnerable#Parse",
        ecosystem="NuGet",
        loop_calls=200_000,
    )
    failures = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)


@requires_dotnet
def test_aspnet_route_auth_inventory_and_apm_conflict_fallback(
    built_dotnet_artifacts: tuple[Path, Path], tmp_path: Path
):
    probe_dll, sample_dll = built_dotnet_artifacts
    watchlist = tmp_path / "watchlist.json"
    watchlist.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-12-04T00:00:00Z",
                "entries": [
                    {
                        "finding_fingerprint": "fp-dotnet-1",
                        "advisory": "GHSA-test-dotnet",
                        "ecosystem": "NuGet",
                        "package": "AspNetSample",
                        "version": "1.0.0",
                        "granularity": "symbol",
                        "symbols": ["AspNetSample.Vulnerable#Parse"],
                        "source": "osv",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    events_file = tmp_path / "events.ndjson"
    env = {
        **os.environ,
        "DOTNET_STARTUP_HOOKS": str(probe_dll),
        "SECFOO_SENSOR": "1",
        "SECFOO_WATCHLIST": str(watchlist),
        "SECFOO_EVENTS_OUT": str(events_file),
        "SECFOO_CONFORMANCE_STEP": "request",
        "SECFOO_CONFORMANCE_SENTINEL": "s3cr3t-SENTINEL-73",
        # Simulate another APM profiler attached without setting CORECLR_PROFILER_PATH
        "CORECLR_ENABLE_PROFILING": "1",
        "CORECLR_PROFILER": "{11111111-2222-3333-4444-555555555555}",
    }
    env.pop("SECFOO_SENSOR_ADDR", None)

    proc = subprocess.run(  # nosec B603
        [DOTNET_BIN, str(sample_dll)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "External profiler" in proc.stderr and "Step 1" in proc.stderr

    raw_text = events_file.read_text(encoding="utf-8")
    assert "s3cr3t-SENTINEL-73" not in raw_text
    assert "/users/8675309" not in raw_text

    lines = [line for line in raw_text.splitlines() if line.strip()]
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("/app", "dotnet-app", "local")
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
            fingerprint="fp-dotnet-1",
            run_id=run_id,
            current_ref="D1",
            package="AspNetSample",
            severity="High",
        )
        report = ingest_events(repo.connection, pid, lines)
        assert report.skipped == []
        assert report.hits == 1
        row = repo.connection.execute(
            "SELECT symbol, route, auth, count FROM runtime_evidence WHERE finding_fingerprint = 'fp-dotnet-1'"
        ).fetchone()
        assert tuple(row) == ("AspNetSample.Vulnerable#Parse", "GET /users/{id}", "authenticated", 1)
