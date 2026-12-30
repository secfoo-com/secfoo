"""#69: Attribute runtime hits to live traffic (route template, auth state, job context)."""
from __future__ import annotations

import functools
import json
import shutil
import subprocess
import sys
import types
import uuid
from pathlib import Path
from wsgiref.util import setup_testing_defaults

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secfoo.runtime.evidence import ingest_events, validate_event
from secfoo.runtime.protocol import FORBIDDEN_PATTERNS, SENTINEL
from secfoo.sensor.context import (
    SecfooASGIMiddleware,
    SecfooDjangoMiddleware,
    SecfooWSGIMiddleware,
    detect_auth_state,
    install_flask,
    install_framework_hooks,
    job_context,
    request_context,
    resolve_hit_context,
    sanitize_route_template,
)
from secfoo.sensor.probe import Probe
from secfoo.storage.repository import RunRepository
from secfoo.web import sca_runtime


class _MemoryTransport:
    def __init__(self) -> None:
        self.batches: list[list[dict]] = []

    def send(self, events: list[dict]) -> bool:
        self.batches.append(events)
        return True

    def close(self) -> None:
        pass

    def reopen(self):
        return self


def _make_watchlist(tmp_path: Path, *, module_name: str, func_name: str, fp: str = "fp-vuln-1") -> Path:
    path = tmp_path / "watchlist.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-11-30T00:00:00Z",
                "entries": [
                    {
                        "finding_fingerprint": fp,
                        "advisory": "GHSA-test-69",
                        "ecosystem": "PyPI",
                        "package": "demo-vuln",
                        "version": "1.0.0",
                        "granularity": "symbol",
                        "symbols": [f"{module_name}.{func_name}"],
                        "source": "osv",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_sanitize_route_template_and_privacy():
    assert sanitize_route_template("get", "/users/{id}") == "GET /users/{id}"
    assert sanitize_route_template("POST", "/users/<int:user_id>/") == "POST /users/{user_id}"
    assert sanitize_route_template("GET", "users/<slug:name>") == "GET /users/{name}"
    assert sanitize_route_template("GET", "/users/8675309?token=secret") == "unknown"
    assert sanitize_route_template("GET", "https://example.com/users/1") == "unknown"
    assert sanitize_route_template("GET", "/a#frag") == "unknown"
    assert sanitize_route_template("GET", "/a b") == "unknown"
    assert sanitize_route_template("GET", None) == "unknown"


def test_detect_auth_state_uses_presence_not_values():
    assert detect_auth_state(headers=[(b"authorization", b"Bearer secret")]) == "authenticated"
    assert detect_auth_state(headers={"Cookie": "theme=dark; sessionid=abc123"}) == "authenticated"
    assert detect_auth_state(headers={"Cookie": "theme=dark"}) == "anonymous"
    assert detect_auth_state(framework_authenticated=True) == "authenticated"
    assert detect_auth_state(framework_authenticated=False) == "anonymous"
    assert detect_auth_state() == "unknown"


def test_fastapi_auto_hook_attributes_route_auth_jobs_and_no_privacy_leaks(tmp_path, monkeypatch):
    mod = types.ModuleType("demo_fastapi_vuln_69")

    def sink(value: str) -> str:
        return value.upper()

    mod.sink = sink
    monkeypatch.setitem(__import__("sys").modules, "demo_fastapi_vuln_69", mod)

    app = FastAPI()

    @app.get("/users/{user_id}")
    def read_user(user_id: str, token: str = ""):
        return {"res": mod.sink(f"{user_id}:{token}")}

    @app.post("/orders/{order_id}")
    def create_order(order_id: str):
        return {"res": mod.sink(order_id)}

    @app.get("/health")
    def health():
        return {"ok": True}

    watchlist = _make_watchlist(tmp_path, module_name="demo_fastapi_vuln_69", func_name="sink", fp="fp-fastapi-1")
    transport = _MemoryTransport()
    probe = Probe(watchlist_path=str(watchlist), transport=transport, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        client = TestClient(app)
        # Concrete ID + query secret + bearer secret must NEVER leak into evidence
        r1 = client.get(f"/users/8675309?token={SENTINEL}")
        assert r1.status_code == 200
        r2 = client.post("/orders/42", headers={"Authorization": f"Bearer {SENTINEL}"})
        assert r2.status_code == 200
        r3 = client.get("/health", headers={"Cookie": f"sessionid={SENTINEL}"})
        assert r3.status_code == 200

        with job_context("nightly sync"):
            mod.sink("background-job")
        # Unmatched call outside any request -> unknown
        mod.sink("cli-startup")
    finally:
        probe.stop()

    assert transport.batches
    events = transport.batches[-1]
    dumped = "\n".join(json.dumps(e) for e in events)
    assert SENTINEL not in dumped
    assert "8675309" not in dumped
    for pat in FORBIDDEN_PATTERNS:
        assert pat.search(dumped) is None

    for event in events:
        validate_event(event)

    [session] = [e for e in events if e["type"] == "session"]
    assert session["routes_seen"] == {
        "GET /health": 1,
        "GET /users/{user_id}": 1,
        "POST /orders/{order_id}": 1,
    }

    hits = {(h["route"], h.get("auth")): h["count"] for h in events if h.get("type") == "hit"}
    assert hits[("GET /users/{user_id}", "anonymous")] == 1
    assert hits[("POST /orders/{order_id}", "authenticated")] == 1
    assert hits[("job:nightly-sync", None)] == 1
    assert hits[("unknown", None)] == 1

    # End-to-end ingest + SCA runtime summary ('reached on X of Y routes seen')
    db_path = tmp_path / "db.sqlite"
    with RunRepository(db_path=db_path) as repo:
        pid = repo.upsert_project("https://github.com/acme/demo", "demo", "github")
        run_id = repo.get_run(
            repo.create_run(project_id=pid, skill_id="sca-reachability", skill_name="SCA", agent_id="claude", confluence_urls=[])
        ).id
        repo.upsert_sca_finding(
            project_id=pid,
            fingerprint="fp-fastapi-1",
            run_id=run_id,
            current_ref="D1",
            package="demo-vuln",
            severity="High",
            version="1.0.0",
            ecosystem="PyPI",
            reachability="Not reachable",
        )
        rep = ingest_events(repo.connection, pid, [json.dumps(e) for e in events])
        assert rep.skipped == []
        status = sca_runtime.status_for(
            repo.connection,
            project_id=pid,
            fingerprint="fp-fastapi-1",
            package="demo-vuln",
            ecosystem="PyPI",
            scanned_version="1.0.0",
        )
        assert status.state == "reached"
        assert status.coverage.routes_seen_total == 3
        assert "reached on 2 of 3 routes seen" in status.summary


def e_is_hit(event: dict) -> bool:
    return event.get("type") == "hit"


def test_explicit_asgi_wsgi_flask_and_django_middlewares(monkeypatch):
    # Flask WSGI adapter with <int:id> rule template
    fake_flask = types.SimpleNamespace(
        request=types.SimpleNamespace(url_rule=types.SimpleNamespace(rule="/items/<int:item_id>"))
    )
    monkeypatch.setitem(__import__("sys").modules, "flask", fake_flask)
    seen: list[tuple[str, str]] = []

    class DummyFlaskApp:
        def wsgi_app(self, environ, start_response):
            seen.append(resolve_hit_context())
            start_response("200 OK", [])
            return [b"ok"]

    flask_app = DummyFlaskApp()
    install_flask(flask_app)
    flask_app.wsgi_app(
        {
            "REQUEST_METHOD": "DELETE",
            "PATH_INFO": "/items/999",
            "QUERY_STRING": f"token={SENTINEL}",
            "HTTP_COOKIE": f"session={SENTINEL}",
        },
        lambda *_args: None,
    )
    assert seen == [("DELETE /items/{item_id}", "authenticated")]

    # Generic WSGI middleware with unrouted request stays "unknown" (never leaks PATH_INFO)
    seen.clear()

    def bare_wsgi(environ, start_response):
        seen.append(resolve_hit_context())
        start_response("200 OK", [])
        return [b"ok"]

    wrapped_wsgi = SecfooWSGIMiddleware(bare_wsgi)
    wrapped_wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": f"/secret/{SENTINEL}"}, lambda *_args: None)
    assert seen == [("unknown", "anonymous")]

    # Django middleware reads resolver_match.route + user.is_authenticated
    seen.clear()
    django_mw = SecfooDjangoMiddleware(lambda req: seen.append(resolve_hit_context()) or "resp")
    req_anon = types.SimpleNamespace(
        method="GET",
        path=f"/reports/8675309?x={SENTINEL}",
        resolver_match=types.SimpleNamespace(route="reports/<int:report_id>/"),
        user=types.SimpleNamespace(is_authenticated=False),
        META={},
        COOKIES={},
    )
    django_mw(req_anon)
    assert seen[-1] == ("GET /reports/{report_id}", "anonymous")


def test_node_async_local_storage_and_schema_compatibility():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node binary not available")
    pkg_dir = Path(__file__).resolve().parents[2] / "npm" / "secfoo-sensor"
    proc = subprocess.run([node, "--test", "test/middleware.test.js"], cwd=pkg_dir, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr

    # Emit events from Node Express + Fastify hooks and validate every line with Python #53 validator
    script = (
        "const { NodeHitCollector, expressMiddleware, runWithJob } = require('./index');\n"
        "const c = new NodeHitCollector();\n"
        "const mw = expressMiddleware(c);\n"
        "const req = { method: 'GET', url: '/users/8675309?k=v', headers: { authorization: 'Bearer tok' }, route: { path: '/users/:id' } };\n"
        "const res = { on(ev, cb) { if (ev === 'finish') cb(); } };\n"
        "mw(req, res, () => { c.recordHit('conformance-fp', 'lodash.template'); });\n"
        "runWithJob('export', () => c.recordHit('conformance-fp', 'lodash.template'));\n"
        "console.log(JSON.stringify(c.snapshot()));\n"
    )
    out = subprocess.run([node, "-e", script], cwd=pkg_dir, capture_output=True, text=True, check=True)
    events = json.loads(out.stdout)
    assert len(events) == 3
    for event in events:
        validate_event(event)
    assert any(e.get("route") == "GET /users/{id}" and e.get("auth") == "authenticated" for e in events)
    assert any(e.get("route") == "job:export" for e in events)


def test_asgi_framework_patches_and_preformatted_contexts(monkeypatch):
    import asyncio
    import sys

    # Preformatted request_context variants
    with request_context("POST /items/{id}", auth="authenticated"):
        assert resolve_hit_context() == ("POST /items/{id}", "authenticated")
    with request_context("/only-path"):
        assert resolve_hit_context() == ("/only-path", "unknown")
    with request_context("bad-no-slash"):
        assert resolve_hit_context() == ("unknown", "unknown")

    # Explicit SecfooASGIMiddleware: non-HTTP passthrough, root_path prefix, user.is_authenticated
    seen_asgi: list[tuple[str, str]] = []

    async def inner_asgi(scope, _receive, _send):
        seen_asgi.append(resolve_hit_context())

    mw = SecfooASGIMiddleware(inner_asgi)
    asyncio.run(mw({"type": "websocket"}, None, None))
    assert seen_asgi[-1] == ("unknown", "unknown")

    asyncio.run(
        mw(
            {
                "type": "http",
                "method": "PUT",
                "root_path": "/v2",
                "route": types.SimpleNamespace(path="/accounts/{id}"),
                "user": types.SimpleNamespace(is_authenticated=True),
                "headers": [],
            },
            None,
            None,
        )
    )
    assert seen_asgi[-1] == ("PUT /v2/accounts/{id}", "authenticated")

    # Auto-hook patching for Flask (with flask_login + HTTP_AUTHORIZATION) & Django BaseHandler
    fake_flask_app_mod = types.ModuleType("flask.app")

    class FakeFlask:
        def wsgi_app(self, environ, start_response):
            seen_asgi.append(resolve_hit_context())
            start_response("200 OK", [])
            return [b"ok"]

    fake_flask_app_mod.Flask = FakeFlask
    fake_flask_mod = types.ModuleType("flask")
    fake_flask_mod.request = types.SimpleNamespace(url_rule=types.SimpleNamespace(rule="/v1/tokens"))
    fake_flask_login = types.ModuleType("flask_login")
    fake_flask_login.current_user = types.SimpleNamespace(is_authenticated=False)
    monkeypatch.setitem(sys.modules, "flask.app", fake_flask_app_mod)
    monkeypatch.setitem(sys.modules, "flask", fake_flask_mod)
    monkeypatch.setitem(sys.modules, "flask_login", fake_flask_login)

    fake_django_mod = types.ModuleType("django.core.handlers.base")

    class FakeBaseHandler:
        def _get_response(self, request):
            seen_asgi.append(resolve_hit_context())
            return "ok"

    fake_django_mod.BaseHandler = FakeBaseHandler
    monkeypatch.setitem(sys.modules, "django.core.handlers.base", fake_django_mod)

    install_framework_hooks("flask.app")
    install_framework_hooks("django.core.handlers.base")

    FakeFlask().wsgi_app(
        {"REQUEST_METHOD": "POST", "HTTP_AUTHORIZATION": f"Bearer {SENTINEL}"},
        lambda *_a: None,
    )
    assert seen_asgi[-1] == ("POST /v1/tokens", "authenticated")

    FakeBaseHandler()._get_response(
        types.SimpleNamespace(
            method="GET",
            resolver_match=types.SimpleNamespace(route="admin/users/<id>/"),
            user=types.SimpleNamespace(is_authenticated=True),
            META={},
            COOKIES={},
        )
    )
    assert seen_asgi[-1] == ("GET /admin/users/{id}", "authenticated")


def test_django_re_path_async_and_duplicate_middleware_guards(monkeypatch):
    import asyncio
    import sys

    from secfoo.sensor.context import _django_extract, _flask_extract_route

    # 1. Flask LocalProxy raising RuntimeError outside request context fails open cleanly.
    class _OutsideContextProxy:
        def __getattr__(self, _name):
            raise RuntimeError("Working outside of request context.")

    assert _flask_extract_route(_OutsideContextProxy()) is None

    # 2. Django re_path regex normalization preserves query-string rejection.
    req = types.SimpleNamespace(
        method="GET",
        resolver_match=types.SimpleNamespace(route=r"^legacy/(?P<slug>[a-z0-9-]+)/$"),
        user=types.SimpleNamespace(is_authenticated=False),
        META={},
        COOKIES={},
    )
    assert _django_extract(req) == ("GET /legacy/{slug}", "anonymous")
    assert sanitize_route_template("GET", "/users/123?token=secret") == "unknown"

    # 3. Django async BaseHandler._get_response_async hook + nested middleware dedup.
    seen_async: list[tuple[str, str]] = []
    fake_django_async = types.ModuleType("django.core.handlers.base")

    class FakeAsyncHandler:
        def _get_response(self, request):
            seen_async.append(resolve_hit_context())
            return "sync"

        async def _get_response_async(self, request):
            seen_async.append(resolve_hit_context())
            return "async"

    fake_django_async.BaseHandler = FakeAsyncHandler
    monkeypatch.setitem(sys.modules, "django.core.handlers.base", fake_django_async)
    install_framework_hooks("django.core.handlers.base")
    asyncio.run(FakeAsyncHandler()._get_response_async(req))
    assert seen_async[-1] == ("GET /legacy/{slug}", "anonymous")

    # 4. Explicit SecfooASGIMiddleware + Starlette auto-hook does not double-count routes_seen.
    mod = types.ModuleType("demo_dedup_fa")
    mod.sink = lambda x: x
    monkeypatch.setitem(sys.modules, "demo_dedup_fa", mod)

    app = FastAPI()
    app.add_middleware(SecfooASGIMiddleware)

    @app.get("/items/{item_id}")
    def read_item(item_id: str):
        return {"item": mod.sink(item_id)}

    @app.get("/health")
    def health():
        return {"ok": True}

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        wl = _make_watchlist(Path(tmp), module_name="demo_dedup_fa", func_name="sink", fp="fp-dedup")
        tr = _MemoryTransport()
        probe = Probe(watchlist_path=str(wl), transport=tr, app_root=tmp, flush_seconds=60.0)
        probe.start()
        try:
            client = TestClient(app)
            assert client.get("/health").status_code == 200
            assert client.get("/items/42").status_code == 200
        finally:
            probe.stop()
        [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
        assert session["routes_seen"] == {"GET /health": 1, "GET /items/{item_id}": 1}


def test_real_flask_blueprints_and_non_hit_routes_do_not_crash(tmp_path):
    flask = pytest.importorskip("flask")
    mod = types.ModuleType("demo_real_flask_vuln")
    mod.sink = functools.partial(lambda v: v.upper())
    __import__("sys").modules["demo_real_flask_vuln"] = mod

    app = flask.Flask(__name__)
    bp = flask.Blueprint("api", __name__, url_prefix="/api")

    @app.get("/health")
    def health():
        return {"ok": True}

    @bp.get("/items/<int:item_id>")
    def item(item_id: int):
        return {"val": mod.sink(str(item_id))}

    app.register_blueprint(bp)
    wl = _make_watchlist(tmp_path, module_name="demo_real_flask_vuln", func_name="sink", fp="fp-real-flask")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        client = app.test_client()
        assert client.get("/health").status_code == 200
        assert client.get("/api/items/7").status_code == 200
    finally:
        probe.stop()
    [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
    assert session["routes_seen"] == {"GET /api/items/{item_id}": 1, "GET /health": 1}


def test_real_django_urlconf_and_re_path_attribution(tmp_path):
    django = pytest.importorskip("django")
    from django.conf import settings
    from django.http import JsonResponse
    from django.test import Client
    from django.urls import include, path, re_path

    mod = types.ModuleType("demo_real_django_vuln")
    mod.sink = lambda v: v.upper()
    __import__("sys").modules["demo_real_django_vuln"] = mod

    urlconf = types.ModuleType("demo_real_django_urls")
    urlconf.urlpatterns = [
        path("health/", lambda _req: JsonResponse({"ok": True})),
        path("api/", include([path("items/<int:item_id>/", lambda _req, item_id: JsonResponse({"v": mod.sink(str(item_id))}))])),
        re_path(r"^legacy/(?P<slug>[a-z0-9-]+)/$", lambda _req, slug: JsonResponse({"v": mod.sink(slug)})),
    ]
    __import__("sys").modules["demo_real_django_urls"] = urlconf

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="field-test-only",
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF="demo_real_django_urls",
            INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions"],
            MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )
        django.setup()
    else:
        settings.ROOT_URLCONF = "demo_real_django_urls"

    wl = _make_watchlist(tmp_path, module_name="demo_real_django_vuln", func_name="sink", fp="fp-real-django")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        client = Client()
        assert client.get("/health/").status_code == 200
        assert client.get("/api/items/9/").status_code == 200
        assert client.get("/legacy/v1-test/", HTTP_AUTHORIZATION="Bearer demo").status_code == 200
    finally:
        probe.stop()
    hits = {(h["route"], h.get("auth")): h["count"] for h in tr.batches[-1] if h["type"] == "hit"}
    assert hits[("GET /api/items/{item_id}", "anonymous")] == 1
    assert hits[("GET /legacy/{slug}", "authenticated")] == 1


def _call_wsgi(
    application,
    *,
    method: str = "GET",
    path: str = "/",
    headers: dict[str, str] | None = None,
) -> tuple[str, bytes]:
    environ: dict[str, object] = {}
    setup_testing_defaults(environ)
    environ["REQUEST_METHOD"] = method
    environ["PATH_INFO"] = path
    for name, value in (headers or {}).items():
        environ[f"HTTP_{name.upper().replace('-', '_')}"] = value

    status_holder: list[str] = []

    def start_response(status: str, _response_headers, _exc_info=None):
        status_holder.append(status)

    body = application(environ, start_response)
    try:
        payload = b"".join(body)
    finally:
        if hasattr(body, "close"):
            body.close()
    return status_holder[0], payload


def test_plain_wsgi_wrapper_preserves_django_route_template_and_auth(tmp_path, monkeypatch):
    django = pytest.importorskip("django")
    from django.conf import settings
    from django.core.wsgi import get_wsgi_application
    from django.http import JsonResponse
    from django.urls import include, path, re_path

    tag = uuid.uuid4().hex[:8]
    mod_name = f"demo_plain_wsgi_django_vuln_{tag}"
    urlconf_name = f"demo_plain_wsgi_django_urls_{tag}"

    mod = types.ModuleType(mod_name)
    mod.sink = lambda v: v.upper()
    monkeypatch.setitem(sys.modules, mod_name, mod)

    urlconf = types.ModuleType(urlconf_name)
    urlconf.urlpatterns = [
        path("health/", lambda _req: JsonResponse({"ok": True})),
        path("api/", include([path("items/<int:item_id>/", lambda _req, item_id: JsonResponse({"v": mod.sink(str(item_id))}))])),
        re_path(r"^legacy/(?P<slug>[a-z0-9-]+)/$", lambda _req, slug: JsonResponse({"v": mod.sink(slug)})),
    ]
    monkeypatch.setitem(sys.modules, urlconf_name, urlconf)

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="field-test-only",
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF=urlconf_name,
            INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions"],
            MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )
        django.setup()
    monkeypatch.setattr(settings, "ROOT_URLCONF", urlconf_name)

    application = SecfooWSGIMiddleware(get_wsgi_application())
    wl = _make_watchlist(tmp_path, module_name=mod_name, func_name="sink", fp=f"fp-plain-wsgi-django-{tag}")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        status, _ = _call_wsgi(application, path="/health/")
        assert status.startswith("200")
        status, _ = _call_wsgi(application, path="/api/items/9/")
        assert status.startswith("200")
        status, _ = _call_wsgi(application, path="/legacy/v1-test/", headers={"Authorization": "Bearer demo"})
        assert status.startswith("200")
    finally:
        probe.stop()

    [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
    assert session["routes_seen"] == {
        "GET /api/items/{item_id}": 1,
        "GET /health": 1,
        "GET /legacy/{slug}": 1,
    }
    hits = {(h["route"], h.get("auth")): h["count"] for h in tr.batches[-1] if h["type"] == "hit"}
    assert hits[("GET /api/items/{item_id}", "anonymous")] == 1
    assert hits[("GET /legacy/{slug}", "authenticated")] == 1
    assert all(route != "unknown" for route, _ in hits)


def test_plain_wsgi_wrapper_preserves_flask_route_template_and_auth(tmp_path, monkeypatch):
    flask = pytest.importorskip("flask")

    tag = uuid.uuid4().hex[:8]
    mod_name = f"demo_plain_wsgi_flask_vuln_{tag}"
    mod = types.ModuleType(mod_name)
    mod.sink = functools.partial(lambda v: v.upper())
    monkeypatch.setitem(sys.modules, mod_name, mod)

    flask_app = flask.Flask(f"{__name__}_{tag}")
    bp = flask.Blueprint("api", __name__, url_prefix="/api")

    @flask_app.get("/health")
    def health():
        return {"ok": True}

    @bp.get("/items/<int:item_id>")
    def item(item_id: int):
        return {"val": mod.sink(str(item_id))}

    flask_app.register_blueprint(bp)
    application = SecfooWSGIMiddleware(flask_app)

    wl = _make_watchlist(tmp_path, module_name=mod_name, func_name="sink", fp=f"fp-plain-wsgi-flask-{tag}")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        status, _ = _call_wsgi(application, path="/health")
        assert status.startswith("200")
        status, _ = _call_wsgi(application, path="/api/items/7")
        assert status.startswith("200")
        status, _ = _call_wsgi(application, path="/api/items/8", headers={"Authorization": "Bearer demo"})
        assert status.startswith("200")
    finally:
        probe.stop()

    [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
    assert session["routes_seen"] == {"GET /api/items/{item_id}": 2, "GET /health": 1}
    hits = {(h["route"], h.get("auth")): h["count"] for h in tr.batches[-1] if h["type"] == "hit"}
    assert hits[("GET /api/items/{item_id}", "anonymous")] == 1
    assert hits[("GET /api/items/{item_id}", "authenticated")] == 1
    assert all(route != "unknown" for route, _ in hits)


def test_plain_wsgi_wrapper_with_auth_extractor_preserves_auth_and_inner_template(tmp_path, monkeypatch):
    flask = pytest.importorskip("flask")

    tag = uuid.uuid4().hex[:8]
    mod_name = f"demo_wsgi_auth_merge_vuln_{tag}"
    mod = types.ModuleType(mod_name)
    mod.sink = lambda v: v.upper()
    monkeypatch.setitem(sys.modules, mod_name, mod)

    flask_app = flask.Flask(f"{__name__}_auth_{tag}")

    @flask_app.get("/api/items/<int:item_id>")
    def item(item_id: int):
        return {"val": mod.sink(str(item_id))}

    application = SecfooWSGIMiddleware(
        flask_app,
        auth_extractor=lambda env: bool(env.get("HTTP_X_CUSTOM_AUTH")),
    )

    wl = _make_watchlist(tmp_path, module_name=mod_name, func_name="sink", fp=f"fp-auth-merge-{tag}")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        status, _ = _call_wsgi(application, path="/api/items/12", headers={"X-Custom-Auth": "1"})
        assert status.startswith("200")
    finally:
        probe.stop()

    [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
    assert session["routes_seen"] == {"GET /api/items/{item_id}": 1}
    hits = {(h["route"], h.get("auth")): h["count"] for h in tr.batches[-1] if h["type"] == "hit"}
    assert hits == {("GET /api/items/{item_id}", "authenticated"): 1}


def test_outer_wsgi_with_route_extractor_wins_and_avoids_double_counting(tmp_path, monkeypatch):
    flask = pytest.importorskip("flask")

    tag = uuid.uuid4().hex[:8]
    mod_name = f"demo_outer_route_extractor_vuln_{tag}"
    mod = types.ModuleType(mod_name)
    mod.sink = lambda v: v.upper()
    monkeypatch.setitem(sys.modules, mod_name, mod)

    flask_app = flask.Flask(f"{__name__}_outer_{tag}")

    @flask_app.get("/api/items/<int:item_id>")
    def item(item_id: int):
        return {"val": mod.sink(str(item_id))}

    inner = SecfooWSGIMiddleware(flask_app)
    application = SecfooWSGIMiddleware(inner, route_extractor=lambda _env: "/outer/{id}")

    wl = _make_watchlist(tmp_path, module_name=mod_name, func_name="sink", fp=f"fp-outer-route-{tag}")
    tr = _MemoryTransport()
    probe = Probe(watchlist_path=str(wl), transport=tr, app_root=str(tmp_path), flush_seconds=60.0)
    probe.start()
    try:
        status, _ = _call_wsgi(application, path="/api/items/5")
        assert status.startswith("200")
    finally:
        probe.stop()

    [session] = [e for e in tr.batches[-1] if e["type"] == "session"]
    assert session["routes_seen"] == {"GET /outer/{id}": 1}
    hits = {(h["route"], h.get("auth")): h["count"] for h in tr.batches[-1] if h["type"] == "hit"}
    assert hits == {("GET /outer/{id}", "anonymous"): 1}
