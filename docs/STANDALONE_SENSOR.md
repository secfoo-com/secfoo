# Standalone Runtime Sensor (`secfoo sensor`)

`secfoo sensor` runs alongside applications as a sidecar container or host daemon, accepting `#73` probe streams over Unix sockets, loopback TCP, or Windows named pipes and forwarding aggregated `#53` evidence batches and heartbeats to `secfoo serve`.

## Explicit-Only Rules

- Nothing starts the sensor automatically: it is never started by `secfoo run` and never installed unless you explicitly run `secfoo sensor install`.
- Refuses to start when `SECFOO_API_KEY` / `SECFOO_API_KEY_FILE`, `SECFOO_SERVER` (or `secfoo cloud login`), or `SECFOO_PROJECT` is missing.
- Refuses to listen on routable addresses (only `127.0.0.1`, `::1`, `localhost`, `unix://`, or `npipe://` are accepted).

## Resource Bounds & Defaults

- **Flush interval (`--flush-interval`)**: `5.0s` (with exponential backoff up to `60s` when the server is unreachable).
- **Heartbeat interval (`--heartbeat-interval`)**: `30.0s` (`POST /api/runtime/v1/heartbeat`, including `dropped` counts).
- **Watchlist poll (`--watchlist-poll-interval`)**: `300.0s` (`5 min`, `GET /api/runtime/v1/watchlist` with `ETag` / `If-None-Match` and atomic file replacement).
- **Disk spool (`--max-spool`)**: `50 MB` (`52,428,800` bytes). Drops oldest batches first when full and reports drop counts in the next heartbeat.
- **In-memory cap**: `10,000` pending distinct keys/events per flush cycle.

## Liveness & Service Installation

- `secfoo sensor status` reads the liveness status JSON and exits `0` when running or `1` when stopped/missing.
- `secfoo sensor install` writes a `systemd` unit (`secfoo-sensor.service`), `launchd` plist (`com.secfoo.sensor.plist`), or Windows Service script (`install-secfoo-sensor.ps1`).
