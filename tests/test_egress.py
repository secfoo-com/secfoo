"""Tests for egress URL allowlist validation."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from secfoo.egress import PORTAL_HOST, EgressError, require_https_origin, require_origin


class TestRequireHttpsOrigin:
    def test_accepts_ipv6_literal_with_and_without_port(self):
        origin_with_port = require_https_origin("https://[::1]:8443/api/v1")
        assert origin_with_port == "https://[::1]:8443"
        assert urlsplit(origin_with_port).hostname == "::1"
        assert urlsplit(origin_with_port).port == 8443

        origin_no_port = require_https_origin("https://[2001:db8::1]/memory")
        assert origin_no_port == "https://[2001:db8::1]"
        assert urlsplit(origin_no_port).hostname == "2001:db8::1"

    @pytest.mark.parametrize(
        "url",
        [
            "https://@memory.secfoo.com/api",
            "https://:@memory.secfoo.com/api",
            "https://user@memory.secfoo.com/api",
            "https://user:pass@memory.secfoo.com/api",
            "https://:pass@memory.secfoo.com/api",
        ],
    )
    def test_rejects_embedded_userinfo_including_empty(self, url: str):
        with pytest.raises(EgressError):
            require_https_origin(url)

    @pytest.mark.parametrize(
        "url",
        [
            "https://memory.secfoo.com:0/api",
            "https://[::1]:0/api",
            "https://memory.secfoo.com:99999/api",
            "https://memory.secfoo.com:abc/api",
        ],
    )
    def test_rejects_port_zero_and_invalid_ports(self, url: str):
        with pytest.raises(EgressError):
            require_https_origin(url)

    def test_preserves_standard_https_and_strips_path_and_trailing_dot(self):
        assert (
            require_https_origin("https://Memory.Secfoo.com./v1?x=1")
            == "https://memory.secfoo.com"
        )
        assert (
            require_https_origin("https://memory.secfoo.com:8443/v1")
            == "https://memory.secfoo.com:8443"
        )


class TestRequireOrigin:
    @pytest.mark.parametrize(
        "url",
        [
            f"https://@{PORTAL_HOST}/api",
            f"https://:@{PORTAL_HOST}/api",
            f"https://user@{PORTAL_HOST}/api",
            f"https://{PORTAL_HOST}:0/api",
            f"https://{PORTAL_HOST}:8443/api",
            f"http://{PORTAL_HOST}/api",
        ],
    )
    def test_rejects_empty_userinfo_port_zero_and_wrong_scheme_or_port(self, url: str):
        with pytest.raises(EgressError):
            require_origin(url, host=PORTAL_HOST)

    def test_accepts_portal_host_default_and_443(self):
        assert (
            require_origin(f"https://{PORTAL_HOST}/upload", host=PORTAL_HOST)
            == f"https://{PORTAL_HOST}"
        )
        assert (
            require_origin(f"https://{PORTAL_HOST}:443/upload", host=PORTAL_HOST)
            == f"https://{PORTAL_HOST}"
        )
