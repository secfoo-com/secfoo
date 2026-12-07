#!/usr/bin/env sh
# Opt-in AWS Lambda Extension launcher (#71).
# Runs `secfoo sensor` in background next to the function runtime using tcp://127.0.0.1:7461
# so batches flush out-of-band without slowing cold starts or request handlers.
set -eu
if [ "${SECFOO_SENSOR:-0}" != "1" ]; then
  exec sleep infinity
fi
exec secfoo sensor run --listen "${SECFOO_SENSOR_ADDR:-tcp://127.0.0.1:7461}" --flush-interval "${SECFOO_FLUSH_INTERVAL:-5.0}"
