"""Allowlist for HTTP calls this package makes with user data.

Report upload goes only to https://app.secfoo.com. The optional memory
client accepts the https URL the user configured (the default is
https://memory.secfoo.com, or a self-hosted service) and rejects
cleartext and credentials in the URL.
"""

from __future__ import annotations

from urllib.parse import SplitResult, urlsplit

PORTAL_HOST = "app.secfoo.com"


class EgressError(ValueError):
    pass


def _port(parts: SplitResult, url: str, reason: str) -> int | None:
    # SplitResult.port raises a bare ValueError for a port that is not a
    # number or is out of range; report it like any other refused URL.
    try:
        port = parts.port
    except ValueError:
        raise EgressError(f"refusing URL {url!r}: {reason}") from None
    if port == 0:
        raise EgressError(f"refusing URL {url!r}: {reason}")
    return port


def _has_userinfo(parts: SplitResult) -> bool:
    # Empty userinfo (e.g. https://@host or https://:@host) yields "" rather
    # than None, so truthiness checks alone would let it pass.
    return parts.username is not None or parts.password is not None


def _format_host(hostname: str) -> str:
    # urlsplit().hostname strips brackets around IPv6 literals; restore them so
    # the reconstructed origin remains a valid RFC 3986 URL.
    return f"[{hostname}]" if ":" in hostname else hostname


def require_https_origin(url: str) -> str:
    """Return the https origin of `url`.

    Used for a service the user explicitly configures (secfoo-memory,
    including a self-hosted URL). Rejects cleartext, missing hosts, and
    credentials embedded in the URL. The path is discarded.
    """
    cleaned = (url or "").strip()
    if not cleaned or any(char in cleaned for char in "\r\n\t \\"):
        raise EgressError(f"refusing URL {url!r}: an https URL is required")
    parts = urlsplit(cleaned)
    hostname = (parts.hostname or "").rstrip(".").lower()
    if parts.scheme != "https" or not hostname or _has_userinfo(parts):
        raise EgressError(f"refusing URL {url!r}: an https URL with no credentials is required")
    port = _port(parts, url, "an https URL with a valid port is required")
    host_literal = _format_host(hostname)
    return f"https://{host_literal}:{port}" if port is not None else f"https://{host_literal}"


def require_origin(url: str, *, host: str) -> str:
    """Return `https://host`, or raise if `url` is any other origin.

    Rejects http, other hosts, userinfo, non-443 ports, and whitespace.
    The path is discarded: callers append their own API paths, so a
    config value cannot smuggle a different host into the request.
    """
    cleaned = (url or "").strip()
    if not cleaned or any(char in cleaned for char in "\r\n\t \\"):
        raise EgressError(f"refusing URL {url!r}: only https://{host} is allowed")
    parts = urlsplit(cleaned)
    hostname = (parts.hostname or "").rstrip(".").lower()
    if (
        parts.scheme != "https"
        or hostname != host
        or _port(parts, url, f"only https://{host} is allowed") not in (None, 443)
        or _has_userinfo(parts)
    ):
        raise EgressError(f"refusing URL {url!r}: only https://{host} is allowed")
    return f"https://{host}"
