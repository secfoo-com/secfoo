# Deploying the Secfoo Runtime Sensor (`docs/RUNTIME.md`)

Secfoo's runtime sensor and language probes let you verify which vulnerable packages and symbols are actually loaded and executed in running applications — without changing application source code.

## Opt-in only (Rule 0)

- **Zero effect when disabled:** Every probe is completely inert unless `SECFOO_SENSOR=1` is set. No hooks are installed, no background threads are started, and no sockets or files are opened.
- **No automatic cluster-wide injection:** Kubernetes examples require explicit `secfoo.com/sensor: enabled` workload opt-in.
- **Instant rollback:** Unset `SECFOO_SENSOR` (or set it to `0`) or remove the sidecar to turn instrumentation off completely.

## Deployment modes × runtimes

| Runtime | Injection mechanism (no code change) | Sidecar (K8s, ECS, Cloud Run, Compose) | Host daemon (systemd, Windows, launchd) | Direct (`https://`) / Lambda | Offline (`file://` / `SECFOO_EVENTS_OUT`) |
|---|---|---|---|---|---|
| **Python** | `PYTHONPATH=/opt/secfoo/probe/python` (`sitecustomize.py`) | Yes (`unix://` / `tcp://127.0.0.1`) | Yes (`unix://` / `npipe://`) | Yes | Yes |
| **Node.js** | `NODE_OPTIONS="--require ..."` or `--import ...` | Yes | Yes | Yes | Yes |
| **JVM** | `JAVA_TOOL_OPTIONS="-javaagent:/opt/secfoo/probe/jvm/secfoo-agent.jar"` | Yes | Yes | Yes | Yes |
| **.NET** | `DOTNET_STARTUP_HOOKS` (+ `CORECLR_PROFILER*` for symbol hits) | Yes | Yes | Yes | Yes |
| **Ruby** | `RUBYOPT="-rsecfoo_probe"` | Yes | Yes | Yes | Yes |
| **PHP** | `auto_prepend_file` / extension `.ini` | Yes | Yes | Yes | Yes |
| **Go / Rust** | Binary inventory + Linux eBPF uprobes (sensor-side) | Yes | Yes | N/A | Yes |

## Generate deployment manifests

Generate reviewable, least-privilege manifests with `secfoo sensor manifest`:

```bash
secfoo sensor manifest --platform kubernetes --project my-org/web-app --app web-app --env production
secfoo sensor manifest --platform ecs        --project my-org/web-app --app web-app --env production
secfoo sensor manifest --platform cloud-run  --project my-org/web-app --app web-app --env production
secfoo sensor manifest --platform compose    --project my-org/web-app --app web-app --env production
secfoo sensor manifest --platform systemd    --project my-org/web-app --app web-app --env production
```

Ready-to-copy templates live under [`examples/runtime/`](../examples/runtime/) (`kubernetes/`, `ecs/`, `cloud-run/`, `compose/`, `systemd/`, `windows/`, `lambda/`), and container definitions live under [`deploy/docker/`](../deploy/docker/).

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `SECFOO_SENSOR` | unset (`0`) | Must be `"1"` to enable the probe (Rule 0). |
| `SECFOO_SENSOR_ADDR` | `unix:///var/run/secfoo/sensor.sock` (`npipe:////./pipe/secfoo-sensor` on Windows) | Transport endpoint (`unix://`, `tcp://127.0.0.1:...`, `npipe://`, `file://`, or `https://`). |
| `SECFOO_EVENTS_OUT` | unset | Fallback NDJSON file path for offline mode when `SECFOO_SENSOR_ADDR` is unset. |
| `SECFOO_WATCHLIST` | unset | Path to the watched-symbols JSON file. |
| `SECFOO_API_KEY` | unset | API key for authenticating to `secfoo serve` (passed via secret manager / `secretKeyRef`, never hardcoded). |
| `SECFOO_SENSOR_KEY` | unset | Optional shared secret for local sensor socket authentication. |
| `SECFOO_PROJECT` | unset | Project identifier attached to telemetry batches. |
| `SECFOO_APP` | unset | Application/service name. |
| `SECFOO_ENV` | unset | Deployment environment (e.g. `production`, `staging`). |
| `SECFOO_FLUSH_INTERVAL` | `10` | Flush interval in seconds (`0.05`–`3600`). |

## What is and isn't collected

- **Collected:** Package/library load metadata (`ecosystem`, `package`, `version`, `path`), watched symbol hit counts, sanitized route templates (e.g. `GET /users/{id}`), and authentication presence (`authenticated` vs `anonymous`).
- **Never collected:** Function arguments, return values, request bodies, headers, cookies, query strings, concrete URL IDs/tokens, or environment secrets.

## Disable and uninstall

- **Containers / Kubernetes / ECS / Cloud Run:** Remove `SECFOO_SENSOR=1` or remove the `secfoo.com/sensor: enabled` label and sidecar container.
- **Linux (`systemd`):** `sudo systemctl disable --now secfoo-sensor && sudo rm -f /etc/systemd/system/secfoo-sensor.service`
- **Windows Service:** Run [`examples/runtime/windows/uninstall-service.ps1`](../examples/runtime/windows/uninstall-service.ps1).
