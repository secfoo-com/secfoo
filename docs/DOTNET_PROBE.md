# .NET Runtime Probe (`DOTNET_STARTUP_HOOKS`)

The .NET probe (`dotnet/Secfoo.Probe`) instruments .NET 6+ applications via `DOTNET_STARTUP_HOOKS` with zero application code changes. (A native `ICorProfilerCallback` / ReJIT profiler for arbitrary method hits and .NET Framework 4.x will follow in a separate PR.)

## Usage

```sh
DOTNET_STARTUP_HOOKS=/opt/secfoo/probe/dotnet/Secfoo.Probe.dll dotnet app.dll
```

By default the hook is inert unless `SECFOO_SENSOR=1` is set (Rule 0).

## Capabilities

- **Inventory (`#68`):** Parses `*.deps.json` and monitors
  `AppDomain.CurrentDomain.GetAssemblies()` / `AssemblyLoad` to map loaded
  assemblies to `NuGet` package IDs and versions.
- **Routes & auth (`#69`):** Subscribes to `DiagnosticListener`
  (`Microsoft.AspNetCore.Hosting.HttpRequestIn`), extracts
  `RouteEndpoint.RoutePattern.RawText`, and tracks per-request context in
  `AsyncLocal<T>` with presence-only auth classification.
- **APM coexistence:** If another `CORECLR_PROFILER` / `COR_PROFILER` CLSID is
  already attached, the probe logs a warning and continues safely in Step 1 (managed hook) mode.

## Building

```sh
dotnet build dotnet/Secfoo.Probe/Secfoo.Probe.csproj -c Release
```

## Conformance & Overhead

Measured with `secfoo sensor conformance` against `dotnet/examples/AspNetSample` (.NET 8.0):

- `6/6` conformance checks passed (`inert`, `call`, `nocall`, `privacy`, `fail-open`, `overhead`)
- Bare per call: `0.05 µs` → Probed per call: `0.25 µs` (**`+0.20 µs/call`**, budget `50 µs/call`)
- One-time start/exit delta: `0.08 s` (budget `5 s`)
