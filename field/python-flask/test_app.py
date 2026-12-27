"""Pytest suite for field/python-flask (#319)."""

from __future__ import annotations

from app import create_app


def test_health() -> None:
    client = create_app().test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_blueprint_anonymous_and_authenticated() -> None:
    client = create_app().test_client()
    anon = client.post("/api/v1/configs/alpha", json={"yaml": "env: dev"})
    assert anon.status_code == 200
    assert anon.get_json()["authenticated"] is False

    login_resp = client.post("/api/v1/login")
    assert login_resp.status_code == 200
    assert login_resp.get_json()["authenticated"] is True

    authed = client.post("/api/v1/configs/beta", json={"via": "partial"})
    assert authed.status_code == 200
    assert authed.get_json()["authenticated"] is True
