# Field Test: Python Probe on FastAPI + Uvicorn (`#319`)

Recipe: [`field/python-fastapi/`](../../field/python-fastapi/manifest.json)

| Field | Value |
|---|---|
| App, commit, framework, runtime version | `secfoo-field-python-fastapi` (repo `main`), FastAPI `0.168.5` + Uvicorn `0.58.0` on Python `3.12.14` (`sys.monitoring`), and FastAPI `0.162.5` + Uvicorn `0.54.0` on Python `3.10.21` (`sys.setprofile`) |
| Mode | Local test suite (`unittest` / `pytest`) + local Uvicorn server (`single`, `--workers 2`, `--reload`) |
| Watchlist | 2 symbol entries (`vuln_pkg.render_template_unsafe`, `vuln_pkg.unused_legacy_parser`) |
| Per finding | `GHSA-field-py-001` (`vuln_pkg.render_template_unsafe`): static open · runtime `executed` (`10` hits on `GET /render`) · ground truth executed · **correct**<br>`GHSA-field-py-002` (`vuln_pkg.unused_legacy_parser`): static open · runtime `not_observed` (`0` hits) · ground truth not called · **correct** |
| Routes and auth attribution (`#69`) | **correct** (`GET /render` recorded on hits; fixed duplicate `routes_seen` counting when `SecfooASGIMiddleware` is combined with `_patch_starlette` auto-hook) |
| Overhead | Python `3.12.14`: test suite `1.696s`, traffic `p50` `1.829ms -> 13.562ms` (`+11.733ms`), `p99` `26.364ms -> 44.582ms` (`+18.218ms`) over 20 requests.<br>Python `3.10.21`: test suite `2.449s`, traffic `p50` `8.585ms -> 5.144ms` (`-3.441ms`), `p99` `23.269ms -> 30.570ms` (`+7.301ms`) over 20 requests. |
| Fail-open | Sensor killed mid-run / missing socket / malformed watchlist → app unaffected (`conformance` + probe tests pass) |
| Bugs filed | Fixed in `#319`: duplicate `routes_seen` count when explicit `SecfooASGIMiddleware` is used with Starlette auto-hook; `sys.monitoring.DISABLE` persistence across late watchlist resolution; `importlib.metadata` inventory missing PEP 517 wheels on Python `3.10` (`fastapi`, `uvicorn`) and PEP 660 editable installs |

## Additional Checks (`#319`)

- **`uvicorn --workers 2` under `secfoo instrument`:** 3 NDJSON files emitted (master + 2 `spawn` workers), 3 distinct `session` IDs, 10 total hits (`2` + `8` across the two worker sessions) attributed to `GET /render`.
- **`uvicorn --reload` under `secfoo instrument`:** 2 NDJSON files emitted (reloader + server child), 2 distinct `session` IDs, 10 total hits attributed to `GET /render`.
- **`secfoo instrument -o events-{pid}.ndjson -- pytest`:** `1 passed in 0.98s`, NDJSON events emitted and validated.
