"""AWS Lambda / Serverless direct-mode example (#71).

Configure function environment variables directly (no sidecar required):
    SECFOO_SENSOR=1
    SECFOO_SENSOR_ADDR=https://app.secfoo.com
    SECFOO_API_KEY=...        # or SECFOO_API_KEY_FILE
    SECFOO_PROJECT=https://github.com/acme/payments-api
    SECFOO_APP=payments-lambda
    SECFOO_ENV=prod
"""

from __future__ import annotations

import json

from secfoo.sensor import start_from_env


def handler(event: dict, context: object) -> dict:
    probe = start_from_env()
    try:
        return {"statusCode": 200, "body": json.dumps({"ok": True, "probed": probe is not None})}
    finally:
        if probe is not None:
            probe.flush()
