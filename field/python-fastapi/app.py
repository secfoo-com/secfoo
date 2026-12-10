"""Minimal pinned FastAPI application for Secfoo Python probe field tests."""

from __future__ import annotations

import argparse

import uvicorn
import vuln_pkg
from fastapi import FastAPI

app = FastAPI(title="secfoo-field-python-fastapi")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/render")
def render(name: str = "world") -> dict[str, str]:
    return {"rendered": vuln_pkg.render_template_unsafe(name)}


@app.get("/unused")
def unused(payload: str = "") -> dict[str, str]:
    return {"parsed": vuln_pkg.unused_legacy_parser(payload)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
