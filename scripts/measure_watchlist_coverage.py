"""Measure OSV watchlist symbol coverage across ecosystems (#326)."""

from __future__ import annotations

import argparse
import json
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

from secfoo.runtime.watchlist import _osv_symbols, normalize_symbol

DEFAULT_SAMPLES: list[tuple[str, str, str]] = [
    ("Go", "golang.org/x/net", "0.6.0"),
    ("Go", "github.com/gin-gonic/gin", "1.9.0"),
    ("crates.io", "hyper", "0.14.9"),
    ("crates.io", "openssl", "0.10.45"),
    ("PyPI", "pyyaml", "5.3"),
    ("PyPI", "urllib3", "1.26.4"),
    ("PyPI", "django", "4.1.0"),
    ("npm", "lodash", "4.17.20"),
    ("npm", "express", "4.17.1"),
    ("npm", "minimist", "1.2.5"),
    ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
    ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.12.3"),
    ("RubyGems", "nokogiri", "1.13.6"),
    ("RubyGems", "activesupport", "6.1.4"),
    ("Packagist", "symfony/http-kernel", "5.4.0"),
    ("NuGet", "Newtonsoft.Json", "12.0.3"),
]


@dataclass
class EcosystemStats:
    ecosystem: str
    advisories: int = 0
    symbol_entries: int = 0
    package_entries: int = 0
    raw_symbols: int = 0
    kept_symbols: int = 0
    dropped_symbols: list[tuple[str, str]] = field(default_factory=list)


def measure_vulns(records: list[tuple[str, str, list[dict[str, Any]]]]) -> dict[str, EcosystemStats]:
    """Aggregate symbol vs package coverage from `(ecosystem, package, vulns)` tuples."""
    stats: dict[str, EcosystemStats] = {}
    for eco, pkg, vulns in records:
        s = stats.setdefault(eco, EcosystemStats(ecosystem=eco))
        for vuln in vulns:
            s.advisories += 1
            raw = _osv_symbols(vuln, eco, pkg)
            s.raw_symbols += len(raw)
            kept: list[str] = []
            for sym in raw:
                norm = normalize_symbol(eco, sym)
                if norm:
                    kept.append(norm)
                else:
                    s.dropped_symbols.append((str(vuln.get("id", "")), sym))
            s.kept_symbols += len(kept)
            if kept:
                s.symbol_entries += 1
            else:
                s.package_entries += 1
    return stats


def query_osv(ecosystem: str, package: str, version: str) -> list[dict[str, Any]]:
    req = urllib.request.Request(  # nosec B310 -- fixed https OSV API URL
        "https://api.osv.dev/v1/query",
        data=json.dumps({"package": {"ecosystem": ecosystem, "name": package}, "version": version}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
        return list(json.loads(resp.read().decode("utf-8")).get("vulns") or [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure OSV watchlist symbol coverage per ecosystem")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown table")
    args = parser.parse_args(argv)

    records = [(eco, pkg, query_osv(eco, pkg, ver)) for eco, pkg, ver in DEFAULT_SAMPLES]
    stats = measure_vulns(records)
    if args.json:
        print(json.dumps({k: asdict(v) for k, v in stats.items()}, indent=2))
        return 0

    print("| Ecosystem | Advisories | Symbol entries | Package entries | Symbol % | Raw symbols | Kept | Dropped |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for eco, s in stats.items():
        pct = f"{(100.0 * s.symbol_entries / s.advisories):.1f}%" if s.advisories else "0.0%"
        print(
            f"| {eco} | {s.advisories} | {s.symbol_entries} | {s.package_entries} | {pct} | "
            f"{s.raw_symbols} | {s.kept_symbols} | {len(s.dropped_symbols)} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
