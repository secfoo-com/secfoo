"""#74: JVM runtime probe (-javaagent) tests and #73 conformance."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess  # nosec B404 -- runs JVM conformance and agent tests
import time
import zipfile
from pathlib import Path

import pytest

from secfoo.runtime.conformance.kit import run_kit
from secfoo.runtime.evidence import ingest_events
from secfoo.storage.repository import RunRepository

ROOT = Path(__file__).resolve().parents[2]
JVM_DIR = ROOT / "jvm" / "secfoo-agent"
AGENT_JAR = JVM_DIR / "target" / "secfoo-agent.jar"
CONFORMANCE_SRC = JVM_DIR / "examples" / "conformance-app" / "src"
SERVLET_JAR = JVM_DIR / "examples" / "servlet-sample" / "target" / "servlet-sample.jar"
SPRING_JAR = JVM_DIR / "examples" / "spring-boot-sample" / "target" / "spring-boot-sample.jar"


def _find_tool(name: str, env_override: str | None = None) -> str | None:
    if env_override:
        candidate = os.environ.get(env_override)
        if candidate and Path(candidate).is_file():
            return candidate
    return shutil.which(name)


JAVA_BIN = _find_tool("java")
JAVAC_BIN = _find_tool("javac")
MVN_BIN = _find_tool("mvn", "SECFOO_MAVEN_BIN")

requires_jdk = pytest.mark.skipif(not (JAVA_BIN and JAVAC_BIN), reason="java/javac not installed on PATH")
requires_maven = pytest.mark.skipif(not (JAVA_BIN and JAVAC_BIN and MVN_BIN), reason="maven/jdk not installed")


def _run_maven(*args: str) -> subprocess.CompletedProcess[str]:
    for attempt in range(3):
        proc = subprocess.run(  # nosec B603 -- fixed Maven args from this test module
            [MVN_BIN, "-B", *args],
            cwd=JVM_DIR,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        output = f"{proc.stdout}\n{proc.stderr}"
        transient_download_failure = re.search(
            r"status code:\s*(?:429|5\d\d)\b|(?:read|connect) timed out|connection reset",
            output,
            re.IGNORECASE,
        )
        if proc.returncode == 0 or not transient_download_failure or attempt == 2:
            return proc
        time.sleep(2**attempt)
    raise AssertionError("unreachable")


@pytest.fixture(scope="module")
def built_agent_jar() -> Path:
    if AGENT_JAR.is_file() and os.environ.get("SECFOO_JVM_REBUILD") != "1":
        return AGENT_JAR
    if not MVN_BIN:
        pytest.skip("mvn not installed and secfoo-agent.jar not prebuilt")
    proc = _run_maven("package")
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert AGENT_JAR.is_file()
    return AGENT_JAR


@pytest.fixture(scope="module")
def compiled_conformance(tmp_path_factory, built_agent_jar: Path) -> Path:
    out_dir = tmp_path_factory.mktemp("jvm-conformance-classes")
    sources = [str(p) for p in sorted(CONFORMANCE_SRC.rglob("*.java"))]
    proc = subprocess.run(  # nosec B603
        [JAVAC_BIN, "-cp", str(built_agent_jar), "-d", str(out_dir), *sources],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    return out_dir


def _build_second_agent_jar(classes_dir: Path, dest_jar: Path) -> Path:
    manifest = "Manifest-Version: 1.0\r\nPremain-Class: com.secfoo.conformance.SecondAgent\r\n\r\n"
    class_rel = Path("com/secfoo/conformance/SecondAgent.class")
    class_rel_inner = Path("com/secfoo/conformance/SecondAgent$1.class")
    with zipfile.ZipFile(dest_jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        for rel in (class_rel, class_rel_inner):
            full = classes_dir / rel
            if full.is_file():
                zf.write(full, rel.as_posix())
    return dest_jar


@requires_maven
def test_maven_junit_suite_passes():
    proc = _run_maven("test")
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "Failures: 0, Errors: 0" in proc.stdout


def test_maven_retries_transient_repository_rate_limit(monkeypatch):
    responses = iter(
        [
            subprocess.CompletedProcess([], 1, "status code: 429", ""),
            subprocess.CompletedProcess([], 0, "BUILD SUCCESS", ""),
        ]
    )
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: calls.append(args) or next(responses))
    monkeypatch.setattr(time, "sleep", lambda _: None)

    proc = _run_maven("package")

    assert proc.returncode == 0
    assert len(calls) == 2


@requires_jdk
def test_jvm_probe_passes_conformance_kit(built_agent_jar: Path, compiled_conformance: Path):
    cmd = [
        JAVA_BIN,
        f"-javaagent:{built_agent_jar}",
        "-cp",
        str(compiled_conformance),
        "com.secfoo.conformance.ConformanceApp",
    ]
    results = run_kit(
        cmd,
        symbol="com.secfoo.conformance.Vulnerable#parse",
        ecosystem="Maven",
        loop_calls=200_000,
    )
    failures = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)


@requires_jdk
def test_jvm_events_ingest_and_route_attribution(built_agent_jar: Path, compiled_conformance: Path, tmp_path: Path):
    watchlist = tmp_path / "watchlist.json"
    watchlist.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-12-03T00:00:00Z",
                "entries": [
                    {
                        "finding_fingerprint": "fp-log4j",
                        "advisory": "CVE-2021-44228",
                        "ecosystem": "Maven",
                        "package": "org.apache.logging.log4j:log4j-core",
                        "version": "2.14.1",
                        "granularity": "symbol",
                        "symbols": ["org.apache.logging.log4j.core.lookup.JndiLookup#lookup"],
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
        "SECFOO_SENSOR": "1",
        "SECFOO_WATCHLIST": str(watchlist),
        "SECFOO_EVENTS_OUT": str(events_file),
        "SECFOO_CONFORMANCE_STEP": "request",
        "SECFOO_CONFORMANCE_SENTINEL": "s3cr3t-SENTINEL-73",
    }
    env.pop("SECFOO_SENSOR_ADDR", None)

    proc = subprocess.run(  # nosec B603
        [
            JAVA_BIN,
            f"-javaagent:{built_agent_jar}",
            "-cp",
            str(compiled_conformance),
            "com.secfoo.conformance.ConformanceApp",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    raw_text = events_file.read_text(encoding="utf-8")
    assert "s3cr3t-SENTINEL-73" not in raw_text
    assert "/users/8675309" not in raw_text

    lines = [line for line in raw_text.splitlines() if line.strip()]
    with RunRepository(db_path=tmp_path / "db.sqlite") as repo:
        pid = repo.upsert_project("/app", "jvm-app", "local")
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
            fingerprint="fp-log4j",
            run_id=run_id,
            current_ref="D1",
            package="org.apache.logging.log4j:log4j-core",
            severity="Critical",
        )
        report = ingest_events(repo.connection, pid, lines)
        assert report.skipped == []
        assert report.hits == 1
        row = repo.connection.execute(
            "SELECT symbol, route, auth, count FROM runtime_evidence WHERE finding_fingerprint = 'fp-log4j'"
        ).fetchone()
        assert tuple(row) == ("org.apache.logging.log4j.core.lookup.JndiLookup#lookup", "GET /users/{id}", "authenticated", 1)


@requires_jdk
def test_dual_agent_coexistence(built_agent_jar: Path, compiled_conformance: Path, tmp_path: Path):
    second_jar = _build_second_agent_jar(compiled_conformance, tmp_path / "second-agent.jar")
    watchlist = tmp_path / "watchlist.json"
    watchlist.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-12-03T00:00:00Z",
                "entries": [
                    {
                        "finding_fingerprint": "fp-dual",
                        "ecosystem": "Maven",
                        "package": "com.secfoo.conformance:app",
                        "version": "1.0",
                        "granularity": "symbol",
                        "symbols": ["com.secfoo.conformance.Vulnerable#parse"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    for order in (
        [f"-javaagent:{second_jar}", f"-javaagent:{built_agent_jar}"],
        [f"-javaagent:{built_agent_jar}", f"-javaagent:{second_jar}"],
    ):
        events_file = tmp_path / f"events-{len(order)}-{order[0].endswith('second-agent.jar')}.ndjson"
        env = {
            **os.environ,
            "SECFOO_SENSOR": "1",
            "SECFOO_WATCHLIST": str(watchlist),
            "SECFOO_EVENTS_OUT": str(events_file),
            "SECFOO_CONFORMANCE_STEP": "call",
        }
        env.pop("SECFOO_SENSOR_ADDR", None)
        proc = subprocess.run(  # nosec B603
            [JAVA_BIN, *order, "-cp", str(compiled_conformance), "com.secfoo.conformance.ConformanceApp"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        hits = [e for e in events if e.get("type") == "hit"]
        assert hits and hits[-1]["count"] == 3


@requires_jdk
def test_watchlist_hot_reload_retransforms_loaded_class(
    built_agent_jar: Path, compiled_conformance: Path, tmp_path: Path
):
    watchlist = tmp_path / "watchlist.json"
    watchlist.write_text(json.dumps({"version": 1, "generated_at": "2026-12-03T00:00:00Z", "entries": []}), encoding="utf-8")
    events_file = tmp_path / "events.ndjson"
    env = {
        **os.environ,
        "SECFOO_SENSOR": "1",
        "SECFOO_WATCHLIST": str(watchlist),
        "SECFOO_WATCHLIST_RECHECK_SECONDS": "0.05",
        "SECFOO_FLUSH_INTERVAL": "0.05",
        "SECFOO_EVENTS_OUT": str(events_file),
    }
    env.pop("SECFOO_SENSOR_ADDR", None)

    proc = subprocess.run(  # nosec B603
        [
            JAVA_BIN,
            f"-javaagent:{built_agent_jar}",
            "-cp",
            str(compiled_conformance),
            "com.secfoo.conformance.RetransformApp",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "retransform ok" in proc.stdout
    events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    hits = [e for e in events if e.get("type") == "hit" and e.get("finding_fingerprint") == "fp-retransform"]
    assert hits and hits[-1]["count"] == 2


@requires_jdk
@pytest.mark.parametrize("sample_jar", [SERVLET_JAR, SPRING_JAR], ids=["servlet", "spring-boot"])
def test_framework_sample_apps_pass_conformance_when_built(built_agent_jar: Path, sample_jar: Path):
    if not sample_jar.is_file():
        pytest.skip(f"{sample_jar.name} not built")
    cmd = [JAVA_BIN, f"-javaagent:{built_agent_jar}", "-jar", str(sample_jar)]
    results = run_kit(
        cmd,
        symbol="org.apache.logging.log4j.core.lookup.JndiLookup#lookup",
        ecosystem="Maven",
        loop_calls=200_000,
    )
    failures = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)
