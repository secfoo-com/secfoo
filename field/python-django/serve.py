"""Server launcher for field/python-django: gunicorn pre-fork on POSIX, wsgiref on Windows."""

from __future__ import annotations

import argparse
import importlib.util
import os
import signal
import sys
from wsgiref.simple_server import WSGIRequestHandler, make_server

from app import application


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    if os.name == "posix" and importlib.util.find_spec("gunicorn") is not None:
        os.execv(
            sys.executable,
            [
                sys.executable,
                "-m",
                "gunicorn",
                "app:application",
                "--bind",
                f"127.0.0.1:{args.port}",
                "--workers",
                "3",
                "--max-requests",
                "10",
                "--log-level",
                "warning",
            ],
        )

    server = make_server("127.0.0.1", args.port, application, handler_class=_QuietHandler)

    def _shutdown(_signum: int, _frame: object) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _shutdown)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
