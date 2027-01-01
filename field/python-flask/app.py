"""Flask + Blueprints + Flask-Login + PyYAML field-test application (#319)."""

from __future__ import annotations

import argparse
import functools
import json
import secrets

import yaml
from flask import Blueprint, Flask, jsonify, request
from flask_login import LoginManager, UserMixin, current_user, login_user
from markupsafe import escape


class _DemoUser(UserMixin):
    def __init__(self, user_id: str) -> None:
        self.id = user_id


def _traced(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def _parse_yaml_hook(payload: dict) -> dict:
    raw_yaml = payload.get("yaml", "mode: safe")
    loaded = yaml.unsafe_load(str(raw_yaml))
    return {"loaded": loaded}


_partial_yaml_loader = functools.partial(yaml.unsafe_load)


@_traced
def _decode_config(raw_json: str) -> dict:
    # Reaches yaml.unsafe_load through a C extension (json.loads object_hook) and decorator.
    return json.loads(raw_json, object_hook=_parse_yaml_hook)


def create_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = secrets.token_hex(16)

    login_manager = LoginManager()
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str) -> _DemoUser:
        return _DemoUser(user_id)

    api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @api_bp.post("/login")
    def login():
        login_user(_DemoUser("field-user"))
        return jsonify({"authenticated": bool(current_user.is_authenticated)})

    @api_bp.post("/configs/<config_name>")
    def load_config(config_name: str):
        body = request.get_json(silent=True) or {"yaml": f"name: {config_name}"}
        if body.get("via") == "partial":
            parsed = _partial_yaml_loader(f"name: {config_name}")
        else:
            parsed = _decode_config(json.dumps(body))
        return jsonify({
            "config": str(escape(config_name)),
            "authenticated": bool(current_user.is_authenticated),
            "parsed": parsed,
        })

    @api_bp.post("/unused/<config_name>")
    def unused_full_load(config_name: str):
        return jsonify({"parsed": yaml.full_load(f"unused: {config_name}")})

    app.register_blueprint(api_bp)
    return app


app = create_app()

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    app.run(host="127.0.0.1", port=args.port, use_reloader=False, threaded=True)
