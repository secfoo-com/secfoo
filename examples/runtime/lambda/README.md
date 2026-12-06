# Secfoo Runtime Sensor for AWS Lambda

Two opt-in deployment modes are supported on serverless functions:

1. **Direct mode (no extension):** Set `SECFOO_SENSOR=1`, `SECFOO_SENSOR_ADDR=https://your-secfoo-serve.example`, and `SECFOO_API_KEY` on the function. Probes batch in memory and POST directly to `secfoo serve`.
2. **Lambda Extension layer:** Package `extension.sh` under `/opt/extensions/secfoo-sensor` so the sensor runs as an external extension process listening on `unix:///tmp/secfoo-sensor.sock` and flushes outside the request path.

Unsetting `SECFOO_SENSOR` disables all instrumentation immediately (Rule 0).
