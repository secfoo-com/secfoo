from __future__ import annotations

import pytest

from secfoo.package_versions import is_exact_version


@pytest.mark.parametrize("version", [
    "4.17.21", "v1.9.0", " 1.2.3 ", "7", "7.0.0-beta.1", "2.0-M1", "1!2.0", "1.0.0+build.5", "Finchley.SR1",
    "r09", "v0.0.0-20230101000000-abcdefabcdef", "2.0.0+incompatible", "1.0.x1",
])
def test_exact_versions(version):
    assert is_exact_version(version)


@pytest.mark.parametrize("version", [
    "", " ", None, ">=2.0", "==2.0", "^4.17.0", "~> 1.2", ">=1,<2", "1.0 || 2.0", "[1.0,2.0)", "*", "4.*",
    "x", "4.x", "4.x.x", "v2.X", "unknown", "unpinned", "latest", "N/A", "\u2014", "2.33.0 (transitive)", "(devel)",
])
def test_ranges_and_placeholders(version):
    assert not is_exact_version(version)
