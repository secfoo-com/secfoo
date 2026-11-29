"""Model discovery, 24h caching, and pre-run validation across agent adapters."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import subprocess  # nosec B404 -- fixed argv, no shell
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from secfoo import config as config_module

if TYPE_CHECKING:
    from secfoo.agents.base import AgentAdapter

CACHE_TTL_SECONDS = 24 * 60 * 60
_HTTP_TIMEOUT_SECONDS = 5
_CLI_TIMEOUT_SECONDS = 10

_PROVIDER_KEY_VARS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY")


@dataclass(frozen=True)
class ModelInfo:
    """One model choice exposed by an agent adapter."""

    id: str
    display_name: str = ""
    source: str = "curated"  # "cli" | "provider" | "litellm" | "curated"
    verified_at: str | None = None

    @property
    def is_live(self) -> bool:
        return self.source != "curated"


def models_cache_path() -> Path:
    return config_module.STORE_DIR / "models.json"


def _env_fingerprint(adapter: AgentAdapter) -> str:
    """Hashes which provider keys are set and where the CLI binary resolves,
    without ever persisting secret values or full paths to the cache file."""
    active_keys = sorted(k for k in _PROVIDER_KEY_VARS if os.environ.get(k))
    binary_path = shutil.which(adapter.binary) if adapter.name != "api" else "api"
    raw = json.dumps({"keys": active_keys, "binary": binary_path or ""}, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _read_cache() -> dict:
    path = models_cache_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_cache(data: dict) -> None:
    path = models_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    config_module.write_private_text(path, json.dumps(data, indent=2))


def _is_fresh(entry: dict, *, fingerprint: str, now: datetime) -> bool:
    if entry.get("fingerprint") != fingerprint:
        return False
    fetched_raw = entry.get("fetched_at")
    if not isinstance(fetched_raw, str):
        return False
    try:
        fetched = datetime.fromisoformat(fetched_raw)
    except ValueError:
        return False
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    return (now - fetched).total_seconds() < CACHE_TTL_SECONDS


def discover_models(adapter: AgentAdapter, *, refresh: bool = False) -> list[ModelInfo]:
    """Return models for `adapter`, reading/updating ~/.secfoo/models.json (24h TTL)."""
    now = datetime.now(timezone.utc)
    fingerprint = _env_fingerprint(adapter)
    cache = _read_cache()

    if not refresh:
        entry = cache.get(adapter.name)
        if isinstance(entry, dict) and _is_fresh(entry, fingerprint=fingerprint, now=now):
            raw_models = entry.get("models")
            if isinstance(raw_models, list):
                try:
                    return [ModelInfo(**m) for m in raw_models if isinstance(m, dict) and isinstance(m.get("id"), str)]
                except TypeError:
                    pass

    models = adapter.list_models()
    cache[adapter.name] = {
        "fetched_at": now.isoformat(),
        "fingerprint": fingerprint,
        "models": [asdict(m) for m in models],
    }
    try:
        _write_cache(cache)
    except OSError:
        pass  # an unwritable store only means no cache; the models are still returned
    return models


def _http_get_json(url: str, headers: dict[str, str]) -> dict | None:
    if not url.startswith("https://"):
        return None
    req = urllib.request.Request(url, headers={**headers, "User-Agent": "secfoo"})
    try:
        with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT_SECONDS) as resp:  # nosec B310 -- hardcoded https:// endpoints only
            data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return None


def fetch_openai_models() -> list[ModelInfo] | None:
    key = (os.environ.get("OPENAI_API_KEY") or "").strip()
    if not key:
        return None
    payload = _http_get_json(
        "https://api.openai.com/v1/models",
        {"Authorization": f"Bearer {key}"},
    )
    if not payload or not isinstance(payload.get("data"), list):
        return None
    items: list[ModelInfo] = []
    for entry in payload["data"]:
        if not isinstance(entry, dict):
            continue
        model_id = entry.get("id")
        if isinstance(model_id, str) and model_id.strip():
            items.append(ModelInfo(id=model_id.strip(), display_name=model_id.strip(), source="provider"))
    return sorted(items, key=lambda m: m.id) if items else None


def fetch_anthropic_models() -> list[ModelInfo] | None:
    key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if not key:
        return None
    payload = _http_get_json(
        "https://api.anthropic.com/v1/models",
        {"x-api-key": key, "anthropic-version": "2023-06-01"},
    )
    if not payload or not isinstance(payload.get("data"), list):
        return None
    items: list[ModelInfo] = []
    for entry in payload["data"]:
        if not isinstance(entry, dict):
            continue
        model_id = entry.get("id")
        if isinstance(model_id, str) and model_id.strip():
            display = entry.get("display_name")
            name = display.strip() if isinstance(display, str) and display.strip() else model_id.strip()
            items.append(ModelInfo(id=model_id.strip(), display_name=name, source="provider"))
    return sorted(items, key=lambda m: m.id) if items else None


def fetch_gemini_models() -> list[ModelInfo] | None:
    key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    if not key:
        return None
    payload = _http_get_json(
        "https://generativelanguage.googleapis.com/v1beta/models",
        {"x-goog-api-key": key},
    )
    if not payload or not isinstance(payload.get("models"), list):
        return None
    items: list[ModelInfo] = []
    for entry in payload["models"]:
        if not isinstance(entry, dict):
            continue
        methods = entry.get("supportedGenerationMethods")
        if isinstance(methods, list) and "generateContent" not in methods:
            continue
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        model_id = raw_name.strip().removeprefix("models/")
        display = entry.get("displayName")
        name = display.strip() if isinstance(display, str) and display.strip() else model_id
        items.append(ModelInfo(id=model_id, display_name=name, source="provider"))
    return sorted(items, key=lambda m: m.id) if items else None


def run_cli_models_command(binary: str, args: list[str]) -> str | None:
    """Run a CLI subcommand to list models; return stdout on 0-exit else None."""
    exe = shutil.which(binary)
    if not exe:
        return None
    try:
        proc = subprocess.run(  # nosec B603 -- resolved binary with fixed args, no shell
            [exe, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_CLI_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return None
    return proc.stdout


def parse_plain_model_lines(stdout: str, *, source: str = "cli") -> list[ModelInfo]:
    """Parse line-oriented CLI output (e.g. `opencode models`) into ModelInfo rows."""
    seen: set[str] = set()
    models: list[ModelInfo] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0].strip(",;")
        if not token or token.lower() in {"id", "model", "models", "name", "available"}:
            continue
        if set(token) <= {"-", "=", "_"}:
            continue
        if token not in seen:
            seen.add(token)
            models.append(ModelInfo(id=token, display_name=token, source=source))
    return models


def closest_model_ids(requested: str, models: Iterable[ModelInfo], *, n: int = 3) -> list[str]:
    """Top `n` closest model IDs via difflib, filling from remaining IDs if needed."""
    ids = [m.id for m in models]
    if not ids:
        return []
    matches = difflib.get_close_matches(requested, ids, n=n, cutoff=0.3)
    if len(matches) < n:
        # Case-insensitive substring or low-cutoff fallback so suggestions stay helpful.
        scored = difflib.get_close_matches(requested, ids, n=n, cutoff=0.0)
        for candidate in scored:
            if candidate not in matches:
                matches.append(candidate)
            if len(matches) >= n:
                break
    return matches[:n]


@dataclass(frozen=True)
class ModelValidation:
    ok: bool
    message: str | None = None
    is_warning: bool = False
    suggestions: tuple[str, ...] = ()


def validate_model_selection(
    agent_id: str,
    model: str,
    *,
    models: list[ModelInfo],
    supports_model: bool,
) -> ModelValidation:
    """Validate `model` against discovered `models`.

    - Unsupported agent (`supports_model=False`) -> hard error.
    - Empty list -> ok (nothing to validate against).
    - Known match -> ok.
    - Unknown against live list -> hard error with up to 3 difflib suggestions.
    - Unknown against curated-only list -> warning only (never blocks).
    """
    if not supports_model:
        return ModelValidation(
            ok=False,
            message=f"Agent {agent_id!r} does not support model selection (--model cannot be used).",
        )
    if not models:
        return ModelValidation(ok=True)

    known = {m.id for m in models}
    if model in known:
        return ModelValidation(ok=True)
    # LiteLLM accepts both "openai/gpt-4.1-mini" and bare "gpt-4.1-mini".
    if agent_id == "api" and any(f"{prefix}/{model}" in known for prefix in ("openai", "anthropic", "gemini")):
        return ModelValidation(ok=True)

    suggestions = tuple(closest_model_ids(model, models, n=3))
    has_live = any(m.is_live for m in models)
    hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
    cmd = f"Run `secfoo models --agent {agent_id}` to list available models."
    if not has_live:
        return ModelValidation(
            ok=True,
            is_warning=True,
            suggestions=suggestions,
            message=(
                f"Model {model!r} is not in {agent_id}'s curated model list.{hint} "
                f"(Curated list only -- proceeding anyway. {cmd})"
            ),
        )
    return ModelValidation(
        ok=False,
        suggestions=suggestions,
        message=f"Unknown model {model!r} for agent {agent_id!r}.{hint} {cmd}",
    )
