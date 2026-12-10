"""Tests for watchlist symbol coverage measurement (#326)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.measure_watchlist_coverage import measure_vulns


class TestWatchlistCoverageMeasurement(unittest.TestCase):
    def test_measure_vulns_counts_symbols_packages_and_notation_drops(self) -> None:
        records = [
            ("Go", "golang.org/x/net", [
                {
                    "id": "GO-2023-1571",
                    "affected": [{
                        "package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                        "ecosystem_specific": {"imports": [
                            {"path": "golang.org/x/net/http2/hpack", "symbols": ["Decoder.DecodeFull", "not a symbol!"]},
                        ]},
                    }],
                },
                {
                    "id": "GO-2023-0002",
                    "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"}}],
                },
            ]),
            ("PyPI", "pyyaml", [
                {"id": "PYSEC-2021-142", "affected": [{"package": {"ecosystem": "PyPI", "name": "pyyaml"}}]},
            ]),
        ]
        stats = measure_vulns(records)
        self.assertEqual(stats["Go"].advisories, 2)
        self.assertEqual(stats["Go"].symbol_entries, 1)
        self.assertEqual(stats["Go"].package_entries, 1)
        self.assertEqual(stats["Go"].raw_symbols, 2)
        self.assertEqual(stats["Go"].kept_symbols, 1)
        self.assertEqual(len(stats["Go"].dropped_symbols), 1)

        self.assertEqual(stats["PyPI"].advisories, 1)
        self.assertEqual(stats["PyPI"].symbol_entries, 0)
        self.assertEqual(stats["PyPI"].package_entries, 1)

    def test_coverage_doc_lists_all_eight_ecosystems(self) -> None:
        doc = (REPO_ROOT / "docs" / "field-tests" / "watchlist-coverage.md").read_text(encoding="utf-8")
        for eco in ("Go", "crates.io", "PyPI", "npm", "Maven", "RubyGems", "Packagist", "NuGet"):
            self.assertIn(eco, doc)


if __name__ == "__main__":
    unittest.main()
