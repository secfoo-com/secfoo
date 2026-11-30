"""Request, job, and auth attribution for the Python runtime probe (#69).

Uses `contextvars.ContextVar` so async tasks and sync threads each keep their own
request context with negligible per-call overhead. Strictly observes privacy:
never reads or records concrete paths, query strings, header/cookie values,
client IPs, user IDs, or request bodies.
"""

from __future__ import annotations

import contextvars
import re
import sys
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"})
_AUTH_HEADER = b"authorization"
_COOKIE_HEADER = b"cookie"
# Presence of these session-like cookie names implies an authenticated browser session.
# Cookie values themselves are never stored or logged.
_SESSION_COOKIE_NAMES = frozenset(
    {
        "session",
        "sessionid",
        "session_id",
        "sid",
        "connect.sid",
        "phpsessid",
        "jsessionid",
        "auth",
        "auth_token",
        "access_token",
        "jwt",
        "_session",
    }
)
_ANGLE_PARAM_RE = re.compile(r"<(?:[A-Za-z_]\w*:)?([A-Za-z_]\w*)>")
_UNSAFE_ROUTE_RE = re.compile(r"://|[?#\r\n\t]")
_JOB_SAFE_RE = re.compile(r"[^A-Za-z0-9._:/-]+")

FRAMEWORK_HOOK_MODULES = frozenset(
    {
        "starlette.applications",
        "flask.app",
        "django.core.handlers.base",
    }
)


@dataclass
class _RequestState:
    route: str = "unknown"
    auth: str = "unknown"
    resolver: Callable[[], tuple[str, str]] | None = None
    resolved: bool = False


_current: contextvars.ContextVar[_RequestState | None] = contextvars.ContextVar(
    "secfoo_request_context", default=None
)
_route_counter: Callable[[str], None] | None = None


def set_route_recorder(recorder: Callable[[str], None] | None) -> None:
    """Register the active probe callback used to count distinct requests per route template."""
    global _route_counter
    _route_counter = recorder


def _record_route(route: str) -> None:
    recorder = _route_counter
    if recorder is not None and route and route not in {"unknown", "startup"} and not route.startswith("job:"):
        recorder(route)


def _norm_method(method: str | None) -> str:
    if not isinstance(method, str):
        return ""
    up = method.strip().upper()
    return up if up in _HTTP_METHODS else ""


def sanitize_route_template(method: str | None, template: str | None) -> str:
    """Build a safe `"METHOD /template"` string or `"unknown"` when no template is available.

    Normalizes Flask/Django `<int:id>` converters to `{id}` and rejects concrete URL
    artifacts (`://`, `?`, `#`, whitespace, or excessively long paths).
    """
    if not isinstance(template, str):
        return "unknown"
    raw = template.strip()
    if not raw or len(raw) > 512 or _UNSAFE_ROUTE_RE.search(raw):
        return "unknown"
    normalized = _ANGLE_PARAM_RE.sub(r"{\1}", raw)
    if not normalized.startswith("/"):
        normalized = "/" + normalized.lstrip("/")
    if normalized != "/" and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    if " " in normalized:
        return "unknown"
    verb = _norm_method(method)
    return f"{verb} {normalized}" if verb else normalized


def _cookie_names_from_header(raw_cookie: bytes | str) -> set[str]:
    text = raw_cookie.decode("latin-1", errors="ignore") if isinstance(raw_cookie, (bytes, bytearray)) else str(raw_cookie)
    names: set[str] = set()
    for part in text.split(";"):
        name, sep, val = part.partition("=")
        if sep and val.strip():
            cleaned = name.strip().lower()
            if cleaned:
                names.add(cleaned)
    return names


def _has_session_cookie_name(names: Iterable[str]) -> bool:
    for name in names:
        low = str(name).strip().lower()
        if low in _SESSION_COOKIE_NAMES or "session" in low:
            return True
    return False


def detect_auth_state(
    *,
    framework_authenticated: bool | None = None,
    headers: Iterable[tuple[bytes | str, bytes | str]] | Mapping[str, str] | None = None,
    cookie_names: Iterable[str] | None = None,
    has_authorization: bool | None = None,
) -> str:
    """Classify request auth as `"authenticated"`, `"anonymous"`, or `"unknown"`.

    Never inspects or persists bearer tokens, session values, claims, or user IDs.
    """
    if framework_authenticated is True:
        return "authenticated"

    auth_seen = bool(has_authorization)
    session_cookie_seen = _has_session_cookie_name(cookie_names) if cookie_names else False

    if headers is not None and not (auth_seen and session_cookie_seen):
        items = headers.items() if isinstance(headers, Mapping) else headers
        for k, v in items:
            key = k.lower() if isinstance(k, bytes) else str(k).lower().encode("latin-1", errors="ignore")
            val_nonempty = bool(v.strip() if isinstance(v, (bytes, bytearray, str)) else v)
            if key == _AUTH_HEADER and val_nonempty:
                auth_seen = True
                break
            if (
                key == _COOKIE_HEADER
                and val_nonempty
                and _has_session_cookie_name(_cookie_names_from_header(v))
            ):
                session_cookie_seen = True

    if auth_seen or session_cookie_seen:
        return "authenticated"
    if framework_authenticated is False or headers is not None or cookie_names is not None or has_authorization is not None:
        return "anonymous"
    return "unknown"


def resolve_hit_context(*, default_route: str = "unknown") -> tuple[str, str]:
    """Return `(route, auth)` for the active Task/thread without raising."""
    state = _current.get()
    if state is None:
        return default_route, "unknown"
    if not state.resolved and state.resolver is not None:
        route, auth = state.resolver()
        state.route = route
        state.auth = auth
        if route != "unknown":
            state.resolved = True
    return state.route, state.auth


@contextmanager
def request_context(
    route: str = "unknown",
    auth: str | None = None,
    *,
    resolver: Callable[[], tuple[str, str]] | None = None,
):
    """Attach an HTTP request's sanitized template and auth posture cleanly via ContextVar."""
    safe_route = route if route in {"unknown", "startup"} or route.startswith("job:") else _clean_preformatted(route)
    safe_auth = auth if auth in {"anonymous", "authenticated", "unknown"} else "unknown"
    state = _RequestState(route=safe_route, auth=safe_auth, resolver=resolver, resolved=resolver is None)
    token = _current.set(state)
    try:
        yield state
    finally:
        try:
            final_route, _ = resolve_hit_context()
            _record_route(final_route)
        finally:
            _current.reset(token)


def _clean_preformatted(route: str) -> str:
    method, _, rest = route.strip().partition(" ")
    if not rest and method.startswith("/"):
        return sanitize_route_template(None, method)
    if rest:
        return sanitize_route_template(method, rest)
    return "unknown"


@contextmanager
def job_context(name: str):
    """Mark background / scheduled execution context cleanly as `job:<name>`."""
    cleaned = _JOB_SAFE_RE.sub("-", (name or "").strip()).strip("-/") or "unknown"
    state = _RequestState(route=f"job:{cleaned[:200]}", auth="unknown", resolved=True)
    token = _current.set(state)
    try:
        yield state
    finally:
        _current.reset(token)


def _starlette_route_template(scope: Mapping[str, object]) -> str:
    route_obj = scope.get("route")
    if route_obj is None:
        return "unknown"
    pattern = getattr(route_obj, "path_format", None) or getattr(route_obj, "path", None)
    if not isinstance(pattern, str) or not pattern:
        return "unknown"
    root_path = scope.get("root_path")
    if isinstance(root_path, str) and root_path and not pattern.startswith(root_path):
        pattern = root_path.rstrip("/") + "/" + pattern.lstrip("/")
    return sanitize_route_template(scope.get("method"), pattern)  # type: ignore[arg-type]


def _starlette_auth(scope: Mapping[str, object]) -> str:
    user = scope.get("user")
    framework_auth: bool | None = None
    if user is not None:
        is_auth = getattr(user, "is_authenticated", None)
        if isinstance(is_auth, bool):
            framework_auth = is_auth
    return detect_auth_state(framework_authenticated=framework_auth, headers=scope.get("headers"))  # type: ignore[arg-type]


class SecfooASGIMiddleware:
    """ASGI middleware capturing route template and auth state for FastAPI/Starlette."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        state = _RequestState(
            resolver=lambda: (_starlette_route_template(scope), _starlette_auth(scope)),
            resolved=False,
        )
        token = _current.set(state)
        try:
            return await self.app(scope, receive, send)
        finally:
            try:
                if _route_counter is not None:
                    final_route = state.route if state.resolved else _starlette_route_template(scope)
                    _record_route(final_route)
            finally:
                _current.reset(token)


class SecfooWSGIMiddleware:
    """WSGI middleware tagging requests using matched templates (or custom extractor, else `"unknown"`)."""

    def __init__(
        self,
        app,
        *,
        route_extractor: Callable[[Mapping[str, object]], str | None] | None = None,
        auth_extractor: Callable[[Mapping[str, object]], bool | None] | None = None,
    ) -> None:
        self.app = app
        self._route_extractor = route_extractor
        self._auth_extractor = auth_extractor

    def __call__(self, environ, start_response):
        def _resolve() -> tuple[str, str]:
            method = environ.get("REQUEST_METHOD")
            template = self._route_extractor(environ) if self._route_extractor is not None else None
            route = sanitize_route_template(method, template)
            fw_auth = self._auth_extractor(environ) if self._auth_extractor is not None else None
            auth_hdr = environ.get("HTTP_AUTHORIZATION")
            cookie_hdr = environ.get("HTTP_COOKIE")
            hdrs: list[tuple[bytes, bytes]] = []
            if auth_hdr:
                hdrs.append((_AUTH_HEADER, b"present"))
            if cookie_hdr:
                hdrs.append((_COOKIE_HEADER, cookie_hdr.encode("latin-1", errors="ignore")))
            return route, detect_auth_state(framework_authenticated=fw_auth, headers=hdrs)

        with request_context(resolver=_resolve):
            return self.app(environ, start_response)


def _flask_extract_route(request_obj) -> str | None:
    rule = getattr(request_obj, "url_rule", None)
    return getattr(rule, "rule", None) if rule is not None else None


def _flask_extract_auth(environ: Mapping[str, object]) -> bool | None:
    try:
        flask_login = sys.modules.get("flask_login")
        if flask_login is not None:
            current_user = getattr(flask_login, "current_user", None)
            if current_user is not None:
                is_auth = getattr(current_user, "is_authenticated", None)
                if isinstance(is_auth, bool):
                    return is_auth
    except Exception:  # noqa: BLE001, S110 # nosec B110 -- fail-open auth helper
        pass
    return None


def install_flask(app) -> None:
    """Wrap a Flask `app` cleanly (idempotent) to attribute hits via `request.url_rule`."""
    if getattr(app, "_secfoo_wrapped", False):
        return
    orig_wsgi = app.wsgi_app

    def _wrapped_wsgi(environ, start_response):
        def _route_getter(_env: Mapping[str, object]) -> str | None:
            flask_mod = sys.modules.get("flask")
            req = getattr(flask_mod, "request", None) if flask_mod is not None else None
            return _flask_extract_route(req) if req is not None else None

        mw = SecfooWSGIMiddleware(orig_wsgi, route_extractor=_route_getter, auth_extractor=_flask_extract_auth)
        return mw(environ, start_response)

    app.wsgi_app = _wrapped_wsgi
    app._secfoo_wrapped = True


def _django_extract(request) -> tuple[str, str]:
    resolver_match = getattr(request, "resolver_match", None)
    pattern = getattr(resolver_match, "route", None) if resolver_match is not None else None
    route = sanitize_route_template(getattr(request, "method", None), pattern)
    user = getattr(request, "user", None)
    fw_auth: bool | None = None
    if user is not None:
        is_auth = getattr(user, "is_authenticated", None)
        if isinstance(is_auth, bool):
            fw_auth = is_auth
    meta = getattr(request, "META", {}) or {}
    cookies = getattr(request, "COOKIES", {}) or {}
    cookie_names = list(cookies.keys()) if isinstance(cookies, Mapping) else []
    auth = detect_auth_state(
        framework_authenticated=fw_auth,
        cookie_names=cookie_names,
        has_authorization=bool(meta.get("HTTP_AUTHORIZATION")),
    )
    return route, auth


class SecfooDjangoMiddleware:
    """Django middleware tagging requests via `request.resolver_match.route` and `request.user`."""

    def __init__(self, get_response) -> None:
        self.get_response = get_response

    def __call__(self, request):
        with request_context(resolver=lambda: _django_extract(request)):
            return self.get_response(request)


def install_framework_hooks(module_name: str | None = None) -> None:
    """Idempotently attach zero-code request attribution hooks to imported web frameworks."""
    targets = (module_name,) if module_name else tuple(FRAMEWORK_HOOK_MODULES)
    for name in targets:
        try:
            if name == "starlette.applications" and "starlette.applications" in sys.modules:
                _patch_starlette(sys.modules["starlette.applications"])
            elif name == "flask.app" and "flask.app" in sys.modules:
                _patch_flask(sys.modules["flask.app"])
            elif name == "django.core.handlers.base" and "django.core.handlers.base" in sys.modules:
                _patch_django(sys.modules["django.core.handlers.base"])
        except Exception:  # noqa: BLE001, S110 # nosec B110 -- never break framework imports
            pass


def _patch_starlette(module) -> None:
    starlette_cls = getattr(module, "Starlette", None)
    if starlette_cls is None or getattr(starlette_cls, "_secfoo_hooked", False):
        return
    orig_call = starlette_cls.__call__

    async def _secfoo_asgi_call(self, scope, receive, send):
        if scope.get("type") != "http":
            return await orig_call(self, scope, receive, send)
        state = _RequestState(
            resolver=lambda: (_starlette_route_template(scope), _starlette_auth(scope)),
            resolved=False,
        )
        token = _current.set(state)
        try:
            return await orig_call(self, scope, receive, send)
        finally:
            try:
                if _route_counter is not None:
                    final_route = state.route if state.resolved else _starlette_route_template(scope)
                    _record_route(final_route)
            finally:
                _current.reset(token)

    starlette_cls.__call__ = _secfoo_asgi_call
    starlette_cls._secfoo_hooked = True


def _patch_flask(module) -> None:
    flask_cls = getattr(module, "Flask", None)
    if flask_cls is None or getattr(flask_cls, "_secfoo_hooked", False):
        return
    orig_wsgi_app = flask_cls.wsgi_app

    def _secfoo_flask_wsgi(self, environ, start_response):
        def _route_getter(_env: Mapping[str, object]) -> str | None:
            flask_mod = sys.modules.get("flask")
            req = getattr(flask_mod, "request", None) if flask_mod is not None else None
            return _flask_extract_route(req) if req is not None else None

        mw = SecfooWSGIMiddleware(
            lambda e, sr: orig_wsgi_app(self, e, sr),
            route_extractor=_route_getter,
            auth_extractor=_flask_extract_auth,
        )
        return mw(environ, start_response)

    flask_cls.wsgi_app = _secfoo_flask_wsgi
    flask_cls._secfoo_hooked = True


def _patch_django(module) -> None:
    handler_cls = getattr(module, "BaseHandler", None)
    if handler_cls is None or getattr(handler_cls, "_secfoo_hooked", False):
        return
    orig_get_response = handler_cls._get_response

    def _secfoo_django_get_response(self, request):
        with request_context(resolver=lambda: _django_extract(request)):
            return orig_get_response(self, request)

    handler_cls._get_response = _secfoo_django_get_response
    handler_cls._secfoo_hooked = True
