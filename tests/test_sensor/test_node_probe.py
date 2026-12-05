"""Cross-language tests and #73 conformance verification for Node.js live sensor (#56)."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 -- runs node test/conformance binaries on test fixtures
from pathlib import Path

import pytest

from secfoo.runtime.conformance.kit import SENTINEL, run_kit

ROOT = Path(__file__).resolve().parents[2]
NPM_SENSOR = ROOT / "npm" / "secfoo-sensor"
NODE_BIN = shutil.which("node")
NPM_BIN = shutil.which("npm")


@pytest.mark.skipif(not NODE_BIN, reason="node runtime not installed")
def test_node_sensor_npm_unit_and_esm_tests():
    # Run directly via `node --test` cleanly on Windows and POSIX without shell=True.
    res = subprocess.run(  # nosec B603
        [
            NODE_BIN,
            "--test",
            str(NPM_SENSOR / "test" / "middleware.test.js"),
            str(NPM_SENSOR / "test" / "probe_cjs.test.js"),
            str(NPM_SENSOR / "test" / "probe_esm.test.mjs"),
        ],
        cwd=str(NPM_SENSOR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + "\n" + res.stderr


@pytest.mark.skipif(not NODE_BIN, reason="node runtime not installed")
def test_node_cjs_probe_passes_conformance_kit(tmp_path):
    mod_dir = tmp_path / "node_modules" / "conformance"
    mod_dir.mkdir(parents=True)
    (mod_dir / "package.json").write_text('{"name":"conformance","version":"1.0.0"}\n', encoding="utf-8")
    (mod_dir / "index.js").write_text("exports.parse = function parse(text) { return String(text).length; };\n", encoding="utf-8")

    app_js = tmp_path / "sample_app.js"
    app_js.write_text(
        (
            "const { runWithRequest } = require(" + json.dumps(str(NPM_SENSOR / "index.js")) + ");\n"
            "const { parse } = require(" + json.dumps(str(mod_dir / "index.js")) + ");\n"
            "const step = process.env.SECFOO_CONFORMANCE_STEP;\n"
            "if (step === 'call') {\n"
            "  for (let i = 0; i < 3; i += 1) parse('payload-' + i);\n"
            "} else if (step === 'request') {\n"
            f"  runWithRequest(() => parse({json.dumps(SENTINEL)}), {{ route: 'POST /orders', auth: 'authenticated' }});\n"
            "} else if (step === 'slow') {\n"
            "  parse('one');\n"
            "  setTimeout(() => { console.log('ok'); }, 150);\n"
            "} else if (step === 'loop') {\n"
            "  const n = Number(process.env.SECFOO_CONFORMANCE_N || 200000);\n"
            "  let total = 0;\n"
            "  for (let i = 0; i < n; i += 1) total += parse('x');\n"
            "  if (total < 0) process.exit(1);\n"
            "}\n"
        ),
        encoding="utf-8",
    )

    results = run_kit(
        [NODE_BIN, "--require", str(NPM_SENSOR / "index.js"), str(app_js)],
        symbol="conformance#parse",
        ecosystem="npm",
        max_call_overhead_us=50.0,
        loop_calls=200_000,
    )
    failed = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failed, "\n".join(failed)


@pytest.mark.skipif(not NODE_BIN, reason="node runtime not installed")
def test_node_esm_probe_passes_conformance_kit(tmp_path):
    mod_dir = tmp_path / "node_modules" / "conformance"
    mod_dir.mkdir(parents=True)
    (mod_dir / "package.json").write_text('{"name":"conformance","version":"1.0.0","type":"module","main":"./index.mjs"}\n', encoding="utf-8")
    (mod_dir / "index.mjs").write_text("export function parse(text) { return String(text).length; }\n", encoding="utf-8")

    app_mjs = tmp_path / "sample_app.mjs"
    register_url = (NPM_SENSOR / "register.mjs").resolve().as_uri()
    app_mjs.write_text(
        (
            "import { createRequire } from 'node:module';\n"
            f"const req = createRequire(import.meta.url);\n"
            f"const {{ runWithRequest }} = req({json.dumps(str(NPM_SENSOR / 'index.js'))});\n"
            "import { parse } from 'conformance';\n"
            "const step = process.env.SECFOO_CONFORMANCE_STEP;\n"
            "if (step === 'call') {\n"
            "  for (let i = 0; i < 3; i += 1) parse('payload-' + i);\n"
            "} else if (step === 'request') {\n"
            f"  runWithRequest(() => parse({json.dumps(SENTINEL)}), {{ route: 'GET /items/{{id}}', auth: 'anonymous' }});\n"
            "} else if (step === 'slow') {\n"
            "  parse('one');\n"
            "  setTimeout(() => { console.log('ok'); }, 150);\n"
            "} else if (step === 'loop') {\n"
            "  const n = Number(process.env.SECFOO_CONFORMANCE_N || 200000);\n"
            "  let total = 0;\n"
            "  for (let i = 0; i < n; i += 1) total += parse('x');\n"
            "  if (total < 0) process.exit(1);\n"
            "}\n"
        ),
        encoding="utf-8",
    )
    results = run_kit(
        [NODE_BIN, "--import", register_url, str(app_mjs)],
        symbol="conformance#parse",
        ecosystem="npm",
        max_call_overhead_us=50.0,
        loop_calls=200_000,
    )
    failed = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failed, "\n".join(failed)
