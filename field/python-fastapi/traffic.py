"""Traffic driver for field/python-fastapi."""

from __future__ import annotations

import argparse
import json
import time
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--requests", type=int, default=20)
    args = parser.parse_args()

    latencies_ms: list[float] = []
    base = f"http://127.0.0.1:{args.port}"
    for i in range(args.requests):
        url = f"{base}/render?name=user{i}" if i % 2 == 0 else f"{base}/health"
        t0 = time.perf_counter()
        with urllib.request.urlopen(url, timeout=5.0) as resp:  # nosec B310
            if resp.status != 200:
                raise RuntimeError(f"Unexpected status {resp.status} for {url}")
            resp.read()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    print(json.dumps({"latencies_ms": latencies_ms}))


if __name__ == "__main__":
    main()
