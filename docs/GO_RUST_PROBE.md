# Go, Rust, and Native Binary Sensor

Secfoo collects runtime inventory and call-path hits from Go and Rust services without requiring application code changes for package inventory, while offering optional in-process HTTP route middleware for Go.

## 1. Zero-Change Package Inventory (All OSes)

- **Go (`debug/buildinfo`)**: Every Go binary compiled with modules embeds `runtime/debug.BuildInfo`. `secfoo-bin-inventory` (or `secfoo.runtime.binary_inventory.inspect_go_binary`) reads `/proc/<pid>/exe` or the target binary path on Linux, macOS, and Windows and emits `#53` `session` and `load` events (`ecosystem: "Go"`).
- **Rust (`cargo auditable`)**: When built with `cargo auditable`, binaries embed a zlib-compressed JSON dependency list in the `.dep-v0` section. `inspect_rust_binary` extracts `.dep-v0` and emits `#53` `load` events (`ecosystem: "crates.io"`). Binaries built without `cargo auditable` report `inventory: unavailable` cleanly.

## 2. Opt-In Linux eBPF Uprobes (Function Hits)

- On Linux, `secfoo` attaches **entry-only `uprobe`s** to watched Go symbols found in the binary symbol table.
- **No `uretprobe`s**: Return probes rewrite return addresses on the goroutine stack, which is unsafe with Go's dynamic stack growth and async preemption. Entry-only `uprobe`s keep overhead low and preserve stack safety.
- **Privileges & Fallback**: Attaching uprobes requires `CAP_BPF` and `CAP_PERFMON` (run as a host daemon or a Kubernetes sidecar with `shareProcessNamespace: true`). When either capability is absent or on non-Linux hosts, `check_uprobe_capabilities()` falls back cleanly to `inventory-only` mode.

## 3. Opt-In Go Route & Auth Middleware (`secfoo-probe-go`)

Import `github.com/secfoo-com/secfoo/go/secfoo-probe-go` to add `#69` route/auth context and `#73` in-process reporting:

- **Rule 0 (`SECFOO_SENSOR=1`)**: Inert by default. When `SECFOO_SENSOR` is unset or not `"1"`, `Start()` returns immediately with zero goroutines, zero sockets, and zero allocations.
- **Frameworks**: `HTTPMiddleware` (`net/http` & Go 1.22+ `ServeMux`), `ChiMiddleware` (`chi`), `WrapGinContext` (`gin`), and `WrapEchoContext` (`echo`).
- **Privacy**: Strips scheme, host, query strings, and fragments; normalizes numeric and UUID path segments to `{id}` (e.g. `GET /users/{id}`) and reports only boolean `authenticated`.
- **Follow-up**: Rust `tower` HTTP middleware for `#69` is tracked separately.
