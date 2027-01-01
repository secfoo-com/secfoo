# Field Test: Python Probe on Django + URLconf + Gunicorn Recipe (`#319`)

Recipe: [`field/python-django/`](../../field/python-django/manifest.json)

| Field | Value |
|---|---|
| App, commit, framework, runtime version | `python-django` (repo `main`), Django `6.1.4` + PyYAML `6.0.5` on Python `3.12.14` (`sys.monitoring`), and Django `5.2.20` + PyYAML `6.0.5` on Python `3.10.21` (`sys.setprofile`) |
| Mode | Django `Client` test suite + local WSGI server (`gunicorn --workers 3 --max-requests 10` on POSIX, `wsgiref` fallback on Windows) |
| Watchlist | 2 symbol entries on `PyYAML` (`yaml.unsafe_load`, `yaml.full_load`) |
| Per finding | `GHSA-field-django-001` (`yaml.unsafe_load`): static open · runtime `executed` (`14` hits across `GET /api/items/{item_id}` and `GET /legacy/{slug}`) · ground truth executed via `functools.partial` and direct import · **correct**<br>`GHSA-field-django-002` (`yaml.full_load`): static open · runtime `loaded` (`0` hits, `PyYAML` in `load` inventory) · ground truth loaded & never called · **correct** |
| Routes and auth attribution (`#69`) | **correct** (`GET /health/`, `GET /api/items/{item_id}` via `include()`, `GET /legacy/{slug}` via `re_path`, with both `anonymous` and `authenticated` via `HTTP_AUTHORIZATION`) |
| Overhead | Python `3.12.14`: test suite `1.548s`, traffic `p50` `1.677ms -> 1.280ms` (`-0.397ms`), `p99` `25.913ms -> 25.447ms` (`-0.466ms`) over 24 requests.<br>Python `3.10.21`: test suite `2.216s`, traffic `p50` `12.163ms -> 4.100ms` (`-8.063ms`), `p99` `26.571ms -> 28.099ms` (`+1.528ms`) over 24 requests. |
| Fail-open | Missing socket / malformed watchlist / sensor killed mid-run → app unaffected |
| Bugs filed | Fixed in `#319`: Django `re_path(r"^legacy/(?P<slug>...)/$")` was rejected as `"unknown"` due to `?` inside `(?P<...>)`; `BaseHandler._get_response_async` lacked request context hook; `_StreamTransport.reopen()` did not close inherited parent socket fds in forked workers; `_after_fork()` did not call `sys.monitoring.restart_events()` |
