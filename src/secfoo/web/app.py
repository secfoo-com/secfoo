from __future__ import annotations

import logging
import threading
from collections.abc import Iterable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.responses import PlainTextResponse

from secfoo.config import STORE_DIR
from secfoo.runtime import alerts as alerts_module
from secfoo.runtime import api as runtime_api
from secfoo.runtime.alerts import (
    HEARTBEAT_INTERVAL_SECONDS,
    detect_stale_sensors,
    dispatch_webhook,
)
from secfoo.storage.repository import RunRepository
from secfoo.web import security
from secfoo.web.routes import (
    activities,
    agents,
    assessments,
    overview,
    projects,
    responsible_ai,
    runs,
    third_party,
)

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "static"

# Mermaid is an optional asset (~3.6MB), deliberately not shipped in the
# wheel -- `secfoo vendor mermaid` fetches it on demand. It lives in the
# user's store rather than inside the installed package so it survives
# upgrades and works where site-packages is read-only (containers, system
# installs). Reports render diagrams when it's present and fall back to
# readable Mermaid source when it isn't.
VENDOR_DIR = STORE_DIR / "vendor"
MERMAID_BUNDLE = VENDOR_DIR / "mermaid.min.js"


def mermaid_bundle_available() -> bool:
    return MERMAID_BUNDLE.is_file()


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Run periodic runtime sensor health checks outside GET request handlers."""
    stop_event = threading.Event()

    def _check_stale_once(webhook_url: str) -> None:
        pending: list[tuple[str, dict]] = []
        with RunRepository() as repo:
            detect_stale_sensors(
                repo.connection,
                webhook_url=webhook_url,
                sender=lambda url, payload: pending.append((url, payload)),
            )
            repo.connection.commit()
        for url, payload in pending:
            dispatch_webhook(url, payload)

    def _watch_stale_sensors() -> None:
        while not stop_event.wait(HEARTBEAT_INTERVAL_SECONDS):
            webhook_url = alerts_module.configured_webhook_url()
            if not webhook_url:
                continue
            try:
                _check_stale_once(webhook_url)
            except Exception:
                logger.exception("Periodic runtime stale-sensor check failed")

    watcher = threading.Thread(target=_watch_stale_sensors, name="secfoo-stale-sensor-watch", daemon=True)
    watcher.start()
    try:
        yield
    finally:
        stop_event.set()


def create_app(
    *, bind_host: str = "127.0.0.1", allow_insecure_runtime: bool = False, allow_hosts: Iterable[str] = ()
) -> FastAPI:
    app = FastAPI(title="secfoo dashboard", lifespan=_lifespan)
    # Read by the runtime ingest API (#66): on a non-loopback bind it refuses
    # API keys over plain HTTP unless the operator opted in.
    app.state.bind_host = bind_host
    app.state.allow_insecure_runtime = allow_insecure_runtime

    @app.exception_handler(OverflowError)
    async def id_out_of_range(request, exc):
        # A path id wider than SQLite's 64-bit INTEGER (/assessments/99999999999999999999)
        # cannot name a row; sqlite3 raises OverflowError binding it, which was a 500.
        return PlainTextResponse("Not Found", status_code=404)

    @app.middleware("http")
    async def revalidate_static(request, call_next):
        # Make the browser re-check stylesheets/scripts on each load (a cheap
        # 304 via ETag when unchanged). Without this, heuristic caching can
        # keep serving an old design-system.css -- and its @import-ed
        # component files -- after an upgrade, so a new UI looks broken.
        response = await call_next(request)
        if request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"
        return response

    # Added last so it is the outermost layer: Host/Origin checks run before
    # any route, and security headers land on every response, rejections included.
    security.install(app, bind_host=bind_host, allow_hosts=allow_hosts)

    # Mounted BEFORE /static: Starlette matches mounts in registration
    # order, so the broader /static would otherwise swallow /static/vendor.
    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static/vendor", StaticFiles(directory=str(VENDOR_DIR)), name="vendor")
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(overview.router)
    app.include_router(activities.router)
    app.include_router(agents.router)
    app.include_router(assessments.router)
    app.include_router(third_party.router)
    app.include_router(responsible_ai.router)
    app.include_router(projects.router)
    app.include_router(runs.router)
    app.include_router(runtime_api.router)
    return app
