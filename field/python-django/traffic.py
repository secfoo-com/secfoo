"""Traffic driver for field/python-django (triggers --max-requests worker recycling)."""

from __future__ import annotations

import argparse
import json
import time
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--requests", type=int, default=24)
    args = parser.parse_args()

    base = f"http://127.0.0.1:{args.port}"
    latencies_ms: list[float] = []
    for i in range(args.requests):
        if i % 3 == 0:
            req = urllib.request.Request(f"{base}/health/")
        elif i % 3 == 1:
            headers = {"Authorization": "Bearer demo-token"} if i % 2 == 1 else {}
            req = urllib.request.Request(f"{base}/api/items/{i}/", headers=headers)
        else:
            req = urllib.request.Request(f"{base}/legacy/item-{i}/")

        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=5.0) as resp:  # nosec B310
            if resp.status != 200:
                raise RuntimeError(f"Unexpected status {resp.status}")
            resp.read()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    print(json.dumps({"latencies_ms": latencies_ms}))


if __name__ == "__main__":
    main()
