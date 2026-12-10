# Real-App Field Tests (`field/`)

Rerunnable end-to-end harness for verifying Secfoo runtime probes against real applications (`#318`).

## Running Locally

List discovered recipes:

```bash
PYTHONPATH=src:. python -m field.run --list
```

Run a single recipe:

```bash
PYTHONPATH=src:. python -m field.run field/python-fastapi
PYTHONPATH=src:. python -m field.run field/node-http
```

Run all recipes and write JSON + Markdown scorecards:

```bash
PYTHONPATH=src:. python -m field.run --all --json-out scorecard.json --markdown-out summary.md
```

Each run:
1. Executes the recipe's own test suite under the Secfoo runtime probe.
2. Drives the recipe's traffic script twice: baseline (probe off) and probed (probe on).
3. Validates all emitted protocol NDJSON lines and diffs observed verdicts against `expected.json`.
4. Prints a scorecard showing `correct`, `wrong "executed" (FP)`, `wrong "not observed" (FN)`, and latency overhead (`p50`/`p99` ms). A regression exits non-zero (`1`).

## Adding a New App Recipe

Adding a new app requires **only** creating a new `field/<runtime>-<app>/` directory — no changes to `field/run.py` or `.github/workflows/field-tests.yml`:

1. Create `field/<runtime>-<app>/`.
2. Add `manifest.json`:
   ```json
   {
     "name": "my-app",
     "runtime": "python",
     "health_path": "/health",
     "watchlist": "watchlist.json",
     "test_command": ["{python}", "-m", "secfoo.sensor", "-m", "unittest", "test_app.py"],
     "serve_command": ["{python}", "-m", "secfoo.sensor", "app.py", "--port", "{port}"],
     "traffic_command": ["{python}", "traffic.py", "--port", "{port}"]
   }
   ```
3. Add `watchlist.json` (watched packages/symbols in `#52` notation), `expected.json` (expected state `executed` or `not_observed` per advisory + `why`), your traffic driver printing `{"latencies_ms": [...]}`, and a `Dockerfile` pinning the runtime/dependencies.

## Weekly CI Workflow

[`.github/workflows/field-tests.yml`](../../.github/workflows/field-tests.yml) runs on `workflow_dispatch` and weekly via `schedule`. It dynamically discovers every `field/*/` directory, runs each in a separate matrix job, posts the scorecard to the job summary, and uploads `scorecard.json` as an artifact.
