# Watchlist Symbol Coverage Across Ecosystems (`#326`)

Measured against live OSV (`https://api.osv.dev/v1/query`) on 2026-12-10 using `secfoo.runtime.watchlist._osv_symbols` and `normalize_symbol` (`scripts/measure_watchlist_coverage.py`).

## Per-Ecosystem Measurement

Sampled 16 real-world packages across 8 ecosystems (`golang.org/x/net@0.6.0`, `github.com/gin-gonic/gin@1.9.0`, `hyper@0.14.9`, `openssl@0.10.45`, `pyyaml@5.3`, `urllib3@1.26.4`, `django@4.1.0`, `lodash@4.17.20`, `express@4.17.1`, `minimist@1.2.5`, `org.apache.logging.log4j:log4j-core@2.14.1`, `com.fasterxml.jackson.core:jackson-databind@2.12.3`, `nokogiri@1.13.6`, `activesupport@6.1.4`, `symfony/http-kernel@5.4.0`, `Newtonsoft.Json@12.0.3`):

| Ecosystem | Advisories | Symbol entries | Package entries | Symbol % | Raw symbols | Kept | Dropped (`NOTATION`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Go | 34 | 25 | 9 | 73.5% | 606 | 606 | 0 |
| crates.io | 36 | 14 | 22 | 38.9% | 24 | 24 | 0 |
| PyPI | 58 | 0 | 58 | 0.0% | 0 | 0 | 0 |
| npm | 7 | 0 | 7 | 0.0% | 0 | 0 | 0 |
| Maven | 23 | 0 | 23 | 0.0% | 0 | 0 | 0 |
| RubyGems | 29 | 0 | 29 | 0.0% | 0 | 0 | 0 |
| Packagist | 2 | 0 | 2 | 0.0% | 0 | 0 | 0 |
| NuGet | 1 | 0 | 1 | 0.0% | 0 | 0 | 0 |
| **Total** | **190** | **39** | **151** | **20.5%** | **630** | **630** | **0** |

## Key Findings

1. **Go and Rust (`crates.io`) are the only ecosystems with OSV symbol coverage today:** Go `ecosystem_specific.imports` populated 25/34 advisories (73.5%, 606 symbols) and RustSec `ecosystem_specific.affects.functions` populated 14/36 advisories (38.9%, 24 symbols), all matching `NOTATION` with 0 drops.
2. **PyPI, npm, Maven, RubyGems, Packagist, and NuGet have 0% OSV symbol coverage:** 120/120 sampled advisories fell back to `"granularity": "package"`, meaning runtime evidence for those ecosystems tops out at `Loaded` unless `--ghsa` returns `vulnerable_functions` or symbol overrides are supplied.
3. **Spot-check against advisories:**
   - `GO-2023-1571` (`golang.org/x/net@0.6.0`) includes `golang.org/x/net/http2/hpack.Decoder.DecodeFull` and `golang.org/x/net/http2.Server.ServeConn`, matching the vulnerable HTTP/2 HPACK & server paths.
   - `RUSTSEC-2021-0078` (`hyper@0.14.9`) includes `hyper::proto::h1::role::parse_headers`, matching the HTTP/1 header parser function fixed in `hyper`.

## Recommended Follow-ups

1. **Local watchlist overrides file:** Support `.secfoo-watchlist-overrides.json` (or `--overrides`) so teams can map known advisories (especially PyPI/npm/Maven) to exact function symbols and have every probe pick them up.
2. **Fix-commit symbol extraction:** Derive changed function/method names from advisory fix commits when OSV/GHSA omit `vulnerable_functions`.
3. **Granularity clarity in UI:** Distinguish `"Loaded · no function-level data for this advisory"` from `"Loaded · watched call not hit"` in `sca_runtime.py` and SARIF output so package-level advisories are never mistaken for unreachable functions.
