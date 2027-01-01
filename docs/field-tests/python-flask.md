# Field Test: Python Probe on Flask + Blueprints + Flask-Login (`#319`)

Recipe: [`field/python-flask/`](../../field/python-flask/manifest.json)

| Field | Value |
|---|---|
| App, commit, framework, runtime version | `python-flask` (repo `main`), Flask `3.1.3` + Flask-Login `0.6.3` + Werkzeug `3.1.9` + Jinja2 `3.1.6` + MarkupSafe `3.0.4` + PyYAML `6.0.5`, tested on Python `3.12.14` (`sys.monitoring`) and Python `3.10.21` (`sys.setprofile`) |
| Mode | `pytest` test suite (`secfoo instrument -o events-{pid}.ndjson -- pytest`) + local Flask threaded server + `ingest_events` / `sca_runtime.status_for` |
| Watchlist | 2 symbol entries on `PyYAML` (`yaml.unsafe_load`, `yaml.full_load`) |
| Per finding | `GHSA-field-flask-001` (`yaml.unsafe_load`): static open · runtime `executed` (`8` hits on `POST /api/v1/configs/{config_name}`) · ground truth executed (reached via `@_traced` decorator, `json.loads(..., object_hook=...)` C extension, and `functools.partial`) · **correct**<br>`GHSA-field-flask-002` (`yaml.full_load`): static open · runtime `loaded` (`0` hits, `PyYAML` in `load` inventory) · ground truth loaded & never called · **correct** |
| Routes and auth attribution (`#69`) | **correct** (`GET /health`, `POST /api/v1/configs/{config_name}` with both `anonymous` and `authenticated` via `Flask-Login` session cookie; `sca_runtime` reports `Reached · POST /api/v1/configs/{config_name} (authenticated) · 1 · reached on 1 of 3 routes seen`) |
| Overhead | Python `3.12.14`: `pytest` wall time `2.283s` bare → `4.240s` probed (`+1.957s`); traffic `p50` `14.922ms -> 15.578ms` (`+0.656ms`), `p99` `19.739ms -> 25.607ms` (`+5.868ms`) over 20 requests.<br>Python `3.10.21`: `pytest` wall time `2.553s` bare → `6.277s` probed (`+3.724s`); traffic `p50` `15.140ms -> 16.650ms` (`+1.510ms`), `p99` `16.725ms -> 29.086ms` (`+12.361ms`) over 20 requests. |
| Fail-open | Missing sensor socket (`tcp://127.0.0.1:<closed>`) → `pytest` exited `0`; malformed `watchlist.json` → `pytest` exited `0` with stderr notice (`JSONDecodeError`); sensor killed mid-run → app unaffected |
| Bugs filed | Fixed in `#319`: Flask `LocalProxy` crashed with `RuntimeError: Working outside of request context.` on routes without watched calls (`/health`) and omitted them from `routes_seen`; `_resolve()` failed on `functools.partial`; Python `3.10` `importlib.metadata` missed `Flask`/`Jinja2`/`Werkzeug`/`click` wheels lacking `top_level.txt` and PEP 660 editable installs |
