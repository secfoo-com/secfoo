#!/bin/sh
# AWS Lambda Extension entrypoint for Secfoo runtime sensor (#71).
# Runs alongside the function handler in the same execution environment and
# relays buffered events to Secfoo on shutdown.
set -eu

exec secfoo sensor serve \
  --listen "${SECFOO_SENSOR_ADDR:-unix:///tmp/secfoo-sensor.sock}" \
  --flush-interval "${SECFOO_FLUSH_INTERVAL:-1}"
