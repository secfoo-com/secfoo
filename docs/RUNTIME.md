# Runtime Sensor Deployment Guide

The Secfoo runtime sensor (`secfoo sensor`) and language probes measure which open-source packages and watched vulnerable functions execute against live traffic—without modifying application code or changing CI/container builds.

---

## 1. Opt-In by Default (Rule 0)

Every probe and deployment artifact is strictly opt-in:
- Installing `secfoo` or copying probe packages never activates instrumentation.
- A probe stays **completely inert** unless `SECFOO_SENSOR=1` is explicitly set (zero hooks, threads, or network connections).
- Cluster-wide manifests and init containers act only when explicitly applied (e.g. `secfoo.com/sensor: "enabled"`).
- Setting `SECFOO_SENSOR=0` (or unsetting it) or removing the sidecar completely disables collection.

---

## 2. Deployment Modes × Runtimes Matrix

| Deployment Mode | Supported Platforms | Probe Transport (`#73`) | Watchlist Source | Best For |
|---|---|---|---|---|
| **Sidecar container** | Kubernetes pods, AWS ECS/Fargate, Google Cloud Run, Azure Container Apps, Nomad, Docker Compose | `unix:///var/run/secfoo/sensor.sock` (shared volume) or `tcp://127.0.0.1:7461` (shared network ns) | Shared volume updated by `secfoo sensor` | Containerized microservices |
| **Host daemon / service** | Linux (`systemd`), macOS (`launchd`), Windows (`sc.exe` / Windows Service) | `unix:///var/run/secfoo/sensor.sock` or `npipe:////./pipe/secfoo-sensor` | Host file written by `secfoo sensor` | VMs, bare metal, multi-worker hosts (`gunicorn`, `puma`, `php-fpm`) |
| **Direct (no sidecar)** | AWS Lambda (direct or Extension layer), Cloud Functions, single-process PaaS | `https://<your-secfoo-server>` (`DirectTransport`, 200 ms cap) or Lambda Extension (`tcp://127.0.0.1:7461`) | Bundled `SECFOO_WATCHLIST` or Extension | Serverless & PaaS without multi-container sidecars |
| **Offline / CI file** | CI test runs, air-gapped environments | `file:///path/events.ndjson` or `SECFOO_EVENTS_OUT` (`{pid}` expanded) | Local `secfoo runtime watchlist` JSON | Test runs ingested later with `secfoo runtime ingest` |

### Runtime evidence from your tests

To turn CI test runs into runtime reachability evidence (works offline with the local SQLite store or with `secfoo cloud login`):

1. `secfoo run --skill sca-reachability --project-name "$PROJECT"`
2. `secfoo runtime watchlist --project "$PROJECT" -o .secfoo-watchlist.json`
3. Run tests with `SECFOO_SENSOR=1 SECFOO_ENV=ci SECFOO_WATCHLIST=.secfoo-watchlist.json SECFOO_EVENTS_OUT=".secfoo-events-{pid}.ndjson"`
4. `secfoo runtime ingest .secfoo-events-<pid>.ndjson --project "$PROJECT"`
5. `secfoo findings export --format sarif --runtime-priority -o secfoo-runtime.sarif && secfoo findings check --fail-on executed:high`

See [examples/ci/github-actions-runtime-loop.yml](../examples/ci/github-actions-runtime-loop.yml) and [examples/ci/gitlab-runtime-loop.yml](../examples/ci/gitlab-runtime-loop.yml). |

### Supported Language Probes & Zero-Code Hooks

| Runtime | Environment Injection | Implemented / Status |
|---|---|---|
| **Python** | `PYTHONPATH=/opt/secfoo/probe/python` (`sitecustomize.py`) or `secfoo instrument` | Implemented (`secfoo.sensor`, Python 3.10–3.13) |
| **Node.js** | `NODE_OPTIONS="--require /opt/secfoo/probe/node/index.js"` (CJS) or `--import /opt/secfoo/probe/node/register.mjs` (ESM) | Implemented (`npm/secfoo-sensor`, Node 18+ / ESM 20.6+) |
| **JVM (Java/Kotlin/Scala)** | `JAVA_TOOL_OPTIONS="-javaagent:/opt/secfoo/probe/jvm/secfoo-agent.jar"` | Implemented (`jvm/secfoo-agent`, `#74`) |
| **.NET** | `DOTNET_STARTUP_HOOKS=/opt/secfoo/probe/dotnet/Secfoo.Probe.dll` | Implemented (`dotnet/Secfoo.Probe`, `#75`; startup hook only, no native CLR profiler yet) |
| **Ruby** | `RUBYOPT="-r/opt/secfoo/probe/ruby/secfoo_probe"` | Implemented (`ruby/secfoo-probe`, `#77`) |
| **PHP** | `auto_prepend_file` / PHP 8 observer extension | Implemented (`php/ext-secfoo`, `#78`) |
| **Go / Rust / Native** | Out-of-process build-metadata inventory + Linux eBPF uprobes (`#76`) | Implemented (`go/secfoo-probe-go`, `#76`) |

The `secfoo-probe` image built from `packaging/docker/Dockerfile.probe` ships the **Python** and **Node.js** probes only. For JVM, .NET, Ruby and PHP, build the probe from its directory in this repository and mount it at the path shown (for example the `secfoo-agent.jar` from `jvm/secfoo-agent` at `/opt/secfoo/probe/jvm/`).

---

## 3. Generate Ready-to-Review Manifests

```bash
secfoo sensor manifest \
  --platform kubernetes \
  --project https://github.com/acme/payments-api \
  --app payments-api \
  --env prod
```

Supported values for `--platform`: `kubernetes`, `ecs`, `cloud-run`, `compose`, `systemd`. Checked-in reference examples live under `examples/runtime/` (`kubernetes/`, `ecs/`, `cloud-run/`, `compose/`, `systemd/`, `windows/`, `lambda/`), and non-root container definitions live in `packaging/docker/Dockerfile.sensor` and `packaging/docker/Dockerfile.probe`.

### Building the Sensor & Probe Images

`.github/workflows/release.yml` publishes `ghcr.io/secfoo-com/secfoo:<version>` for the main CLI/dashboard image. Build the minimal sidecar sensor and probe-init images from this repository and push them to your own registry with an explicit version tag (avoid `:latest`):

```bash
docker build -f packaging/docker/Dockerfile.sensor -t YOUR_REGISTRY/secfoo-sensor:0.3.3 .
docker build -f packaging/docker/Dockerfile.probe -t YOUR_REGISTRY/secfoo-probe:0.3.3 .
```

The `examples/runtime/compose/docker-compose.yml` example builds `packaging/docker/Dockerfile.sensor` directly, while the Kubernetes, ECS, and Cloud Run examples reference `YOUR_REGISTRY/secfoo-sensor:0.3.3` and `YOUR_REGISTRY/secfoo-probe:0.3.3`.

---

## 4. Environment Variables

| Variable | Target | Purpose |
|---|---|---|
| `SECFOO_SENSOR=1` | App | Master switch. Without `1`, probes do nothing at all. |
| `SECFOO_SENSOR_ADDR` | App | `#73` destination: `unix://...`, `tcp://127.0.0.1:<port>`, `npipe:////./pipe/...`, `https://...`, or `file://...`. |
| `SECFOO_EVENTS_OUT` | App | Fallback NDJSON output file when `SECFOO_SENSOR_ADDR` is unset (`{pid}` expands per process). |
| `SECFOO_WATCHLIST` | App / Sensor | Path to watchlist JSON read by probes and kept updated via `ETag` by `secfoo sensor`. |
| `SECFOO_FLUSH_INTERVAL` | App | Seconds between probe flushes before `welcome` overrides it (default `10`). |
| `SECFOO_SENSOR_KEY` | App & Sensor | Optional shared auth token required on `tcp://` listeners. |
| `SECFOO_API_KEY_FILE` / `SECFOO_API_KEY` | Sensor / Direct | Runtime ingest key (`sfc_...`) minted via `secfoo serve key create`. Prefer `SECFOO_API_KEY_FILE`. |
| `SECFOO_SERVER` | Sensor / Direct | URL of `secfoo serve` (`https://...` or loopback `http://`). |
| `SECFOO_PROJECT`, `SECFOO_APP`, `SECFOO_ENV` | Sensor / Direct | Project identifier (`secfoo run` target) plus logical app & environment tags. |

---

## 5. Measured Overhead

- **Python (`secfoo.sensor`):** Verified via `secfoo sensor conformance` under `50 µs` marginal cost per watched call (`sys.monitoring` on Python 3.12+ touches only watched code objects; < 5 s startup/teardown budget).
- **Node.js (`@rakfortltd/secfoo-sensor`):** Measured **`1.88 µs`** marginal overhead per watched call (`node v24.16.0`, `200,000` vs `1,000,000` iterations); both CJS and ESM pass the 6-check `#73` conformance kit well under the 1 ms/request p99 budget.

---

## 6. Privacy Contract (What Is and Is Not Collected)

**Collected:**
- Runtime/language metadata (`session`), loaded package name & version (`load`), and hit counts + trimmed `file:line` app stack frames (`hit`).
- Normalized route templates (e.g. `POST /orders`, `GET /items/{id}`) and `authenticated` / `anonymous` / `unknown` auth state when `#69` middleware is enabled.

**Never collected:**
- Function arguments, return values, local variables, object fields, SQL payloads, or request/response bodies.
- Query strings, cookies, `Authorization` headers, concrete IDs in URL paths (`/users/8675309`), or user identifiers.

---

## 7. Disable & Uninstall

- **Containers (Kubernetes / ECS / Cloud Run / Compose):** Remove `SECFOO_SENSOR=1` or delete the `secfoo-sensor` sidecar / `secfoo-probe-init` init container.
- **Linux systemd:** `sudo systemctl disable --now secfoo-sensor && sudo rm -f /etc/systemd/system/secfoo-sensor.service`
- **macOS launchd:** `launchctl unload -w ~/Library/LaunchAgents/com.secfoo.sensor.plist && rm -f ~/Library/LaunchAgents/com.secfoo.sensor.plist`
- **Windows Service:** Run `examples/runtime/windows/uninstall-service.ps1`.
- **Lambda:** Remove the `SECFOO_SENSOR` environment variable and detach the Extension layer.
