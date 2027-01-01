"""Traffic driver for field/python-flask."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import time
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--requests", type=int, default=20)
    args = parser.parse_args()

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    base = f"http://127.0.0.1:{args.port}"
    latencies_ms: list[float] = []

    login_req = urllib.request.Request(f"{base}/api/v1/login", data=b"", method="POST")
    with opener.open(login_req, timeout=5.0) as resp:  # nosec B310
        if resp.status != 200:
            raise RuntimeError(f"Unexpected login status {resp.status}")
        resp.read()

    for i in range(args.requests):
        if i % 3 == 0:
            req = urllib.request.Request(f"{base}/health", method="GET")
            client = urllib.request.urlopen
        elif i % 3 == 1:
            payload = json.dumps({"yaml": f"item: {i}"}).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/v1/configs/item-{i}",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            client = opener.open
        else:
            payload = json.dumps({"via": "partial"}).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/v1/configs/item-{i}",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            client = urllib.request.urlopen

        t0 = time.perf_counter()
        with client(req, timeout=5.0) as resp:  # nosec B310
            if resp.status != 200:
                raise RuntimeError(f"Unexpected status {resp.status}")
            resp.read()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    print(json.dumps({"latencies_ms": latencies_ms}))


if __name__ == "__main__":
    main()
